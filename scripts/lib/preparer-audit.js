// Preparation de l'audit on-chain EtherShield (partagee par le script et le test 07)
//
// Certaines etapes ne PEUVENT PAS se faire a l'interieur d'une transaction :
//   - tx.origin (faille n°3) : les portefeuilles doivent appartenir au compte
//     externe qui lancera l'audit, donc etre deployes par lui ;
//   - rejeu de signature (faille n°4) : un contrat ne sait pas signer, les
//     signatures sont produites ici avec les cles des comptes de test ;
//   - front-running (faille n°5) : l'engagement du quiz corrige doit preceder la
//     revelation d'au moins DELAI_REVELATION ; on fait avancer l'horloge du reseau
//     local entre les deux transactions.
//
// A n'utiliser que sur le reseau Hardhat local (fonds fictifs).

// Fonds fictifs engages hors chaine par le compte qui lance l'audit.
const FONDS = {
  portefeuille: "10",          // chaque portefeuille (vulnerable et corrige), faille n°3
  tresorerieVulnerableA: "10", // rejouee jusqu'a etre videe, faille n°4
  tresorerieVulnerableB: "1",  // autre instance, une autorisation rejouee
  tresorerieCorrigeeA: "2",    // un paiement legitime de 1 ETH, le reste doit rester
  tresorerieCorrigeeB: "1",    // doit rester intacte
  recompenseQuizCorrige: "1",  // envoyee a ModuleFrontRunning.preparer()
};

// ETH fictif qui reste immobilise dans les encheres auditees (faille n°6) :
// offre du bloqueur dans l'enchere vulnerable (2), offre de Carole meneuse (4)
// et credit du bloqueur dans l'enchere corrigee (2).
const IMMOBILISE_ENCHERES = "8";

const UNE_HEURE = 3600;

async function preparerAudit(hre) {
  const { ethers, network } = hre;
  const [auditeurEOA, autreSignataire] = await ethers.getSigners();
  const eth = (x) => ethers.parseEther(x);

  // --- Faille n°3 : portefeuilles deployes et finances par l'EOA qui lancera l'audit.
  const portefeuilleVulnerable = await ethers.deployContract("PortefeuilleVulnerable", [], {
    value: eth(FONDS.portefeuille),
  });
  const portefeuilleSecurise = await ethers.deployContract("PortefeuilleSecurise", [], {
    value: eth(FONDS.portefeuille),
  });

  // --- Faille n°4 : tresoreries deployees et financees par l'EOA (leur proprietaire).
  const tresoreries = {};
  for (const [cle, nom, fonds] of [
    ["vulnerableA", "TresorerieVulnerable", FONDS.tresorerieVulnerableA],
    ["vulnerableB", "TresorerieVulnerable", FONDS.tresorerieVulnerableB],
    ["corrigeeA", "TresorerieSecurisee", FONDS.tresorerieCorrigeeA],
    ["corrigeeB", "TresorerieSecurisee", FONDS.tresorerieCorrigeeB],
  ]) {
    tresoreries[cle] = await ethers.deployContract(nom);
    await (await tresoreries[cle].deposer({ value: eth(fonds) })).wait();
  }

  // --- Modules d'audit.
  const moduleReentrance = await ethers.deployContract("ModuleReentrance");
  const moduleControleAcces = await ethers.deployContract("ModuleControleAcces");
  const moduleTxOrigin = await ethers.deployContract("ModuleTxOrigin", [
    await portefeuilleVulnerable.getAddress(),
    await portefeuilleSecurise.getAddress(),
  ]);
  const moduleRejeuSignature = await ethers.deployContract("ModuleRejeuSignature", [
    await tresoreries.vulnerableA.getAddress(),
    await tresoreries.vulnerableB.getAddress(),
    await tresoreries.corrigeeA.getAddress(),
    await tresoreries.corrigeeB.getAddress(),
  ]);
  const moduleFrontRunning = await ethers.deployContract("ModuleFrontRunning");
  const moduleDeniDeService = await ethers.deployContract("ModuleDeniDeService");

  // --- Faille n°4 : signatures produites hors chaine. Le destinataire de chaque
  // autorisation est le module, qui joue le prestataire malhonnete.
  const destinataire = await moduleRejeuSignature.getAddress();
  const montant = eth("1");
  const empreinteNaive = ethers.solidityPackedKeccak256(["address", "uint256"], [destinataire, montant]);
  const signatureVulnerable = await auditeurEOA.signMessage(ethers.getBytes(empreinteNaive));

  const { chainId } = await ethers.provider.getNetwork();
  const domaine = {
    name: "TresorerieSecurisee",
    version: "1",
    chainId,
    verifyingContract: await tresoreries.corrigeeA.getAddress(),
  };
  const types = {
    Paiement: [
      { name: "destinataire", type: "address" },
      { name: "montant", type: "uint256" },
      { name: "nonce", type: "uint256" },
      { name: "echeance", type: "uint256" },
    ],
  };
  const maintenant = (await ethers.provider.getBlock("latest")).timestamp;
  const echeanceFuture = maintenant + UNE_HEURE;
  const echeancePassee = maintenant - 1;
  const signer = (compte, nonce, echeance) =>
    compte.signTypedData(domaine, types, { destinataire, montant, nonce, echeance });

  await (
    await moduleRejeuSignature.definirSignatures({
      vulnerable: signatureVulnerable,
      legitime: await signer(auditeurEOA, 0, echeanceFuture),
      echeanceLegitime: echeanceFuture,
      expiree: await signer(auditeurEOA, 1, echeancePassee),
      echeanceExpiree: echeancePassee,
      autreSignataire: await signer(autreSignataire, 1, echeanceFuture),
      echeanceAutre: echeanceFuture,
    })
  ).wait();

  // --- Faille n°5 : phase d'engagement, puis attente du delai de revelation.
  await (await moduleFrontRunning.preparer({ value: eth(FONDS.recompenseQuizCorrige) })).wait();
  const quizSecurise = await ethers.getContractAt("QuizSecurise", await moduleFrontRunning.quizSecurise());
  const delai = await quizSecurise.DELAI_REVELATION();
  await network.provider.send("evm_increaseTime", [Number(delai)]);
  await network.provider.send("evm_mine");

  // --- Auditeur : les modules dans l'ordre du rapport.
  const modules = [
    moduleReentrance,
    moduleControleAcces,
    moduleTxOrigin,
    moduleRejeuSignature,
    moduleFrontRunning,
    moduleDeniDeService,
  ];
  const auditeur = await ethers.deployContract("EtherShieldAuditor", [
    await Promise.all(modules.map((m) => m.getAddress())),
  ]);

  return {
    auditeur,
    modules,
    auditeurEOA,
    autreSignataire,
    portefeuilleVulnerable,
    portefeuilleSecurise,
    tresoreries,
    quizSecurise,
  };
}

module.exports = { preparerAudit, FONDS, IMMOBILISE_ENCHERES };
