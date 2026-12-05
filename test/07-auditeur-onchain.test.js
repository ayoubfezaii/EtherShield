// Tests de l'auditeur on-chain EtherShieldAuditor
// Execution : npx hardhat test test/07-auditeur-onchain.test.js

const { expect } = require("chai");
const hre = require("hardhat");
const { ethers } = hre;
const { loadFixture } = require("@nomicfoundation/hardhat-toolbox/network-helpers");
const { anyValue } = require("@nomicfoundation/hardhat-chai-matchers/withArgs");
const { preparerAudit, FONDS, IMMOBILISE_ENCHERES } = require("../scripts/lib/preparer-audit");

// Plafond de gaz par transaction introduit par l'EIP-7825 (2^24) : l'audit doit
// tenir dans une seule transaction avec une marge confortable.
const PLAFOND_GAZ_TRANSACTION = 16_777_216n;

// Ce que chaque constat doit contenir : identifiant, severite et fichier en cause.
const ATTENDUS = [
  { id: 1, severite: "Critique", fichier: "BanqueVulnerable.sol", vulnerable: "BanqueVulnerable", corrige: "BanqueSecurisee" },
  { id: 2, severite: "Critique", fichier: "CoffreVulnerable.sol", vulnerable: "CoffreVulnerable", corrige: "CoffreSecurise" },
  { id: 3, severite: "Elevee", fichier: "PortefeuilleVulnerable.sol", vulnerable: "PortefeuilleVulnerable", corrige: "PortefeuilleSecurise" },
  { id: 4, severite: "Elevee", fichier: "TresorerieVulnerable.sol", vulnerable: "TresorerieVulnerable", corrige: "TresorerieSecurisee" },
  { id: 5, severite: "Moyenne", fichier: "QuizVulnerable.sol", vulnerable: "QuizVulnerable", corrige: "QuizSecurise" },
  { id: 6, severite: "Elevee", fichier: "EnchereVulnerable.sol", vulnerable: "EnchereVulnerable", corrige: "EnchereSecurisee" },
];

describe("7 - Auditeur on-chain (EtherShieldAuditor)", function () {
  // Preparation hors chaine + deploiement, sans lancer l'audit.
  async function fixturePreparee() {
    return preparerAudit(hre);
  }

  // Meme chose, audit lance par le compte qui a prepare les portefeuilles.
  async function fixtureAuditee() {
    const contexte = await preparerAudit(hre);
    const fonds = await contexte.auditeur.fondsRequis();
    const tx = await contexte.auditeur.connect(contexte.auditeurEOA).runFullAudit({ value: fonds });
    const recu = await tx.wait();
    return { ...contexte, fonds, tx, recu };
  }

  it("lance l'audit complet et stocke un constat par vulnerabilite", async function () {
    const { auditeur } = await loadFixture(fixtureAuditee);

    expect(await auditeur.nombreModules()).to.equal(6);
    expect(await auditeur.getReport()).to.have.lengthOf(6);
  });

  it("summary() : 6 failles confirmees et 6 corrections validees", async function () {
    const { auditeur } = await loadFixture(fixtureAuditee);

    const [total, confirmees, corrigees] = await auditeur.summary();
    expect(total).to.equal(6);
    expect(confirmees).to.equal(6);
    expect(corrigees).to.equal(6);
  });

  it("chaque constat contient les bons champs", async function () {
    const { auditeur, portefeuilleVulnerable, portefeuilleSecurise, tresoreries, quizSecurise } =
      await loadFixture(fixtureAuditee);
    const rapport = await auditeur.getReport();

    for (const [i, attendu] of ATTENDUS.entries()) {
      const f = rapport[i];
      expect(f.id).to.equal(attendu.id);
      expect(f.title).to.not.equal("");
      expect(f.severity).to.equal(attendu.severite);
      expect(f.location).to.equal(`contracts/vulnerable/${attendu.fichier} : ${f.location.split(" : ")[1]}`);
      expect(f.rootCause).to.not.equal("");
      expect(f.fix).to.not.equal("");
      expect(f.exploitSucceeded).to.equal(true);
      expect(f.fixBlocksExploit).to.equal(true);
      expect(f.vulnerableAddr).to.not.equal(f.fixedAddr);

      // Les adresses designent bien des contrats du bon type : le code deploye a
      // la taille de celui de l'artefact compile. (On compare la taille et non le
      // contenu, car les variables `immutable` sont inscrites dans le code au
      // deploiement.)
      const codeVulnerable = await ethers.provider.getCode(f.vulnerableAddr);
      const codeCorrige = await ethers.provider.getCode(f.fixedAddr);
      expect(codeVulnerable.length).to.equal(
        (await hre.artifacts.readArtifact(attendu.vulnerable)).deployedBytecode.length
      );
      expect(codeCorrige.length).to.equal(
        (await hre.artifacts.readArtifact(attendu.corrige)).deployedBytecode.length
      );
    }

    // Contrats prepares hors chaine : ce sont bien eux qui ont ete audites.
    expect(rapport[2].vulnerableAddr).to.equal(await portefeuilleVulnerable.getAddress());
    expect(rapport[2].fixedAddr).to.equal(await portefeuilleSecurise.getAddress());
    expect(rapport[3].vulnerableAddr).to.equal(await tresoreries.vulnerableA.getAddress());
    expect(rapport[3].fixedAddr).to.equal(await tresoreries.corrigeeA.getAddress());
    expect(rapport[4].fixedAddr).to.equal(await quizSecurise.getAddress());

    // Le front-running est explicitement signale comme une simulation.
    expect(rapport[4].title).to.contain("SIMULE");
    expect(rapport[4].rootCause).to.contain("test Hardhat 05");
  });

  it("emet un evenement FindingReported par constat, puis AuditTermine", async function () {
    const { auditeur, auditeurEOA, tx, fonds } = await loadFixture(fixtureAuditee);

    for (const attendu of ATTENDUS) {
      await expect(tx)
        .to.emit(auditeur, "FindingReported")
        .withArgs(attendu.id, anyValue, attendu.severite, true, true, anyValue, anyValue);
    }
    await expect(tx).to.emit(auditeur, "AuditTermine").withArgs(auditeurEOA.address, fonds, anyValue);
  });

  it("rend l'ETH fictif restant a l'appelant", async function () {
    const { auditeur, modules, auditeurEOA } = await loadFixture(fixturePreparee);
    const fonds = await auditeur.fondsRequis();
    expect(fonds).to.equal(ethers.parseEther("30")); // 6 + 10 + 0 + 0 + 1 + 13

    // Bilan attendu pour l'appelant :
    //   + ce qu'il envoie (rendu integralement par les modules 1, 2 et 5)
    //   + les fonds qu'il avait places hors chaine et que les modules recuperent :
    //     portefeuille vulnerable (10), tresoreries vulnerables (10 + 1),
    //     paiement legitime de la tresorerie corrigee (1), recompense du quiz corrige (1)
    //   - les fonds immobilises dans les encheres (8).
    const eth = (x) => ethers.parseEther(x);
    const renduAttendu =
      fonds +
      eth(FONDS.portefeuille) +
      eth(FONDS.tresorerieVulnerableA) +
      eth(FONDS.tresorerieVulnerableB) +
      eth("1") +
      eth(FONDS.recompenseQuizCorrige) -
      eth(IMMOBILISE_ENCHERES);

    const tx = auditeur.connect(auditeurEOA).runFullAudit({ value: fonds });
    await expect(tx).to.emit(auditeur, "AuditTermine").withArgs(auditeurEOA.address, fonds, renduAttendu);
    // changeEtherBalance ignore les frais de gaz de l'appelant.
    await expect(tx).to.changeEtherBalance(auditeurEOA, renduAttendu - fonds);

    // Plus aucun ETH dans l'auditeur ni dans les modules.
    expect(await ethers.provider.getBalance(await auditeur.getAddress())).to.equal(0);
    for (const m of modules) {
      expect(await ethers.provider.getBalance(await m.getAddress())).to.equal(0);
    }
  });

  it("renderReport() rend un rapport texte lisible", async function () {
    const { auditeur } = await loadFixture(fixtureAuditee);
    const texte = await auditeur.renderReport();

    expect(texte).to.contain("Rapport d'audit on-chain EtherShield");
    for (const attendu of ATTENDUS) {
      expect(texte).to.contain(`[Faille ${attendu.id}]`);
    }
    expect(texte).to.contain("attaque REUSSIE -> faille confirmee");
    expect(texte).to.contain("attaque BLOQUEE -> correction validee");
    expect(texte).to.not.contain("NON");
    expect(texte).to.contain("6 failles auditees, 6 confirmees sur les versions vulnerables, 6 corrections validees");
  });

  it("tient dans une seule transaction, loin des limites de gaz", async function () {
    const { recu } = await loadFixture(fixtureAuditee);
    const bloc = await ethers.provider.getBlock(recu.blockNumber);

    expect(recu.gasUsed).to.be.lessThan(bloc.gasLimit / 4n);
    expect(recu.gasUsed).to.be.lessThan(PLAFOND_GAZ_TRANSACTION);
  });

  it("refuse un second audit et des fonds insuffisants", async function () {
    const { auditeur, auditeurEOA, fonds } = await loadFixture(fixtureAuditee);
    await expect(auditeur.connect(auditeurEOA).runFullAudit({ value: fonds })).to.be.revertedWith(
      "Audit deja effectue"
    );

    const { auditeur: neuf, auditeurEOA: compte } = await loadFixture(fixturePreparee);
    await expect(
      neuf.connect(compte).runFullAudit({ value: (await neuf.fondsRequis()) - 1n })
    ).to.be.revertedWith("Fonds fictifs insuffisants");
  });

  it("module tx.origin : l'audit doit etre lance par le proprietaire des portefeuilles", async function () {
    const { auditeur, autreSignataire } = await loadFixture(fixturePreparee);

    // Lance par un autre compte, tx.origin ne correspond plus : le module refuse
    // de produire un constat qui n'aurait aucun sens.
    await expect(
      auditeur.connect(autreSignataire).runFullAudit({ value: await auditeur.fondsRequis() })
    ).to.be.revertedWith("Portefeuilles non detenus par tx.origin");
  });

  it("detecte une correction inefficace (fixBlocksExploit = false)", async function () {
    const [proprietaire] = await ethers.getSigners();

    // On donne au module, comme "version corrigee", un second portefeuille VULNERABLE.
    const v1 = await ethers.deployContract("PortefeuilleVulnerable", [], { value: ethers.parseEther("1") });
    const v2 = await ethers.deployContract("PortefeuilleVulnerable", [], { value: ethers.parseEther("1") });
    const module = await ethers.deployContract("ModuleTxOrigin", [await v1.getAddress(), await v2.getAddress()]);
    const auditeur = await ethers.deployContract("EtherShieldAuditor", [[await module.getAddress()]]);

    await auditeur.connect(proprietaire).runFullAudit();

    const [total, confirmees, corrigees] = await auditeur.summary();
    expect([total, confirmees, corrigees]).to.deep.equal([1n, 1n, 0n]);
    expect(await auditeur.renderReport()).to.contain("attaque NON bloquee -> correction NON validee");
  });
});
