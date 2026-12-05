// Tests de la vulnerabilite n°4 : rejeu de signature (SWC-121)
// Execution : npx hardhat test test/04-rejeu-signature.test.js

const { expect } = require("chai");
const { ethers } = require("hardhat");
const { loadFixture, time } = require("@nomicfoundation/hardhat-toolbox/network-helpers");

const UN_ETHER = ethers.parseEther("1");
const DIX_ETHERS = ethers.parseEther("10");
const UNE_HEURE = 60 * 60;
const UN_AN = 365 * 24 * UNE_HEURE;

// Signature "naive" attendue par TresorerieVulnerable : le proprietaire signe
// seulement keccak256(destinataire, montant), avec le prefixe standard
// "\x19Ethereum Signed Message:\n32" ajoute par signMessage().
async function signerVulnerable(signataire, destinataire, montant) {
  const empreinte = ethers.solidityPackedKeccak256(
    ["address", "uint256"],
    [destinataire, montant]
  );
  return signataire.signMessage(ethers.getBytes(empreinte));
}

// Signature EIP-712 attendue par TresorerieSecurisee. Le domaine lie la
// signature a UN contrat (verifyingContract) sur UNE chaine (chainId).
async function signerSecurise(signataire, tresorerie, { destinataire, montant, nonce, echeance }) {
  const { chainId } = await ethers.provider.getNetwork();
  const domaine = {
    name: "TresorerieSecurisee",
    version: "1",
    chainId,
    verifyingContract: await tresorerie.getAddress(),
  };
  const types = {
    Paiement: [
      { name: "destinataire", type: "address" },
      { name: "montant", type: "uint256" },
      { name: "nonce", type: "uint256" },
      { name: "echeance", type: "uint256" },
    ],
  };
  return signataire.signTypedData(domaine, types, { destinataire, montant, nonce, echeance });
}

describe("4 - Rejeu de signature", function () {
  // Le proprietaire deploie DEUX tresoreries (par exemple deux services de la
  // meme entreprise) et depose 10 ETH dans chacune.
  // Le prestataire est payable par la tresorerie A, mais il est malhonnete.
  function creerFixture(nomTresorerie) {
    return async function fixture() {
      const [proprietaire, prestataire, attaquant, relayeur] = await ethers.getSigners();

      const tresorerieA = await ethers.deployContract(nomTresorerie, [], proprietaire);
      const tresorerieB = await ethers.deployContract(nomTresorerie, [], proprietaire);
      await tresorerieA.connect(proprietaire).deposer({ value: DIX_ETHERS });
      await tresorerieB.connect(proprietaire).deposer({ value: DIX_ETHERS });

      return { tresorerieA, tresorerieB, proprietaire, prestataire, attaquant, relayeur };
    };
  }

  describe("TresorerieVulnerable", function () {
    const fixture = creerFixture("TresorerieVulnerable");

    it("fonctionne normalement pour un paiement autorise", async function () {
      const { tresorerieA, proprietaire, prestataire, relayeur } = await loadFixture(fixture);

      // Le proprietaire signe hors chaine ; un relayeur quelconque soumet la signature.
      const signature = await signerVulnerable(proprietaire, prestataire.address, UN_ETHER);

      await expect(
        tresorerieA.connect(relayeur).executerPaiement(prestataire.address, UN_ETHER, signature)
      ).to.changeEtherBalances([tresorerieA, prestataire], [-UN_ETHER, UN_ETHER]);
    });

    it("FAILLE : la meme signature est rejouee jusqu'a vider la tresorerie", async function () {
      const { tresorerieA, proprietaire, prestataire } = await loadFixture(fixture);

      // Une seule autorisation de 1 ETH...
      const signature = await signerVulnerable(proprietaire, prestataire.address, UN_ETHER);

      // ...soumise 10 fois de suite par le prestataire : chaque rejeu est accepte.
      for (let i = 0; i < 10; i++) {
        await tresorerieA
          .connect(prestataire)
          .executerPaiement(prestataire.address, UN_ETHER, signature);
      }

      // La tresorerie a paye 10 ETH au lieu de 1.
      expect(await ethers.provider.getBalance(await tresorerieA.getAddress())).to.equal(0);
    });

    it("FAILLE : la signature est rejouee sur une autre instance du contrat", async function () {
      const { tresorerieA, tresorerieB, proprietaire, prestataire } = await loadFixture(fixture);

      // Signature destinee a la tresorerie A...
      const signature = await signerVulnerable(proprietaire, prestataire.address, UN_ETHER);
      await tresorerieA.connect(prestataire).executerPaiement(prestataire.address, UN_ETHER, signature);

      // ...acceptee telle quelle par la tresorerie B, qui n'a jamais rien autorise.
      await expect(
        tresorerieB.connect(prestataire).executerPaiement(prestataire.address, UN_ETHER, signature)
      ).to.changeEtherBalances([tresorerieB, prestataire], [-UN_ETHER, UN_ETHER]);
    });

    it("FAILLE : une signature ancienne n'expire jamais", async function () {
      const { tresorerieA, proprietaire, prestataire } = await loadFixture(fixture);

      const signature = await signerVulnerable(proprietaire, prestataire.address, UN_ETHER);

      // Un an plus tard, l'autorisation oubliee est toujours valable.
      await time.increase(UN_AN);
      await expect(
        tresorerieA.connect(prestataire).executerPaiement(prestataire.address, UN_ETHER, signature)
      ).to.changeEtherBalance(prestataire, UN_ETHER);
    });

    it("refuse une signature d'un autre signataire", async function () {
      const { tresorerieA, attaquant } = await loadFixture(fixture);

      // La verification ECDSA elle-meme est correcte : un attaquant ne peut pas
      // fabriquer une autorisation a partir de rien.
      const signature = await signerVulnerable(attaquant, attaquant.address, DIX_ETHERS);
      await expect(
        tresorerieA.connect(attaquant).executerPaiement(attaquant.address, DIX_ETHERS, signature)
      ).to.be.revertedWith("Signature invalide");
    });
  });

  describe("TresorerieSecurisee", function () {
    const fixture = creerFixture("TresorerieSecurisee");

    // Autorisation de 1 ETH pour le prestataire, valable une heure, nonce 0.
    async function autorisationInitiale(tresorerie, proprietaire, prestataire) {
      const paiement = {
        destinataire: prestataire.address,
        montant: UN_ETHER,
        nonce: await tresorerie.nonces(proprietaire.address),
        echeance: (await time.latest()) + UNE_HEURE,
      };
      const signature = await signerSecurise(proprietaire, tresorerie, paiement);
      return { paiement, signature };
    }

    it("fonctionne normalement : paiements successifs avec des nonces croissants", async function () {
      const { tresorerieA, proprietaire, prestataire, relayeur } = await loadFixture(fixture);

      // Premier paiement (nonce 0), soumis par un relayeur.
      const premier = await autorisationInitiale(tresorerieA, proprietaire, prestataire);
      expect(premier.paiement.nonce).to.equal(0);
      await expect(
        tresorerieA
          .connect(relayeur)
          .executerPaiement(prestataire.address, UN_ETHER, premier.paiement.echeance, premier.signature)
      ).to.changeEtherBalances([tresorerieA, prestataire], [-UN_ETHER, UN_ETHER]);
      expect(await tresorerieA.nonces(proprietaire.address)).to.equal(1);

      // Second paiement legitime : nouvelle signature avec le nonce 1.
      const second = await autorisationInitiale(tresorerieA, proprietaire, prestataire);
      expect(second.paiement.nonce).to.equal(1);
      await expect(
        tresorerieA
          .connect(relayeur)
          .executerPaiement(prestataire.address, UN_ETHER, second.paiement.echeance, second.signature)
      )
        .to.emit(tresorerieA, "Paiement")
        .withArgs(prestataire.address, UN_ETHER, 1);
      expect(await tresorerieA.nonces(proprietaire.address)).to.equal(2);
    });

    it("CORRECTION : la meme signature ne peut pas etre rejouee", async function () {
      const { tresorerieA, proprietaire, prestataire } = await loadFixture(fixture);
      const { paiement, signature } = await autorisationInitiale(tresorerieA, proprietaire, prestataire);

      // Premiere utilisation : acceptee.
      await tresorerieA
        .connect(prestataire)
        .executerPaiement(prestataire.address, UN_ETHER, paiement.echeance, signature);

      // Rejeu : le nonce attendu vaut maintenant 1, la signature (nonce 0) ne
      // correspond plus. Le signataire retrouve n'est pas le proprietaire.
      await expect(
        tresorerieA
          .connect(prestataire)
          .executerPaiement(prestataire.address, UN_ETHER, paiement.echeance, signature)
      ).to.be.revertedWith("Signature invalide");

      // Un seul ETH est sorti de la tresorerie.
      expect(await ethers.provider.getBalance(await tresorerieA.getAddress())).to.equal(
        DIX_ETHERS - UN_ETHER
      );
    });

    it("CORRECTION : la signature est refusee par une autre instance du contrat", async function () {
      const { tresorerieA, tresorerieB, proprietaire, prestataire } = await loadFixture(fixture);
      const { paiement, signature } = await autorisationInitiale(tresorerieA, proprietaire, prestataire);

      // La tresorerie B a elle aussi un nonce de 0 pour le proprietaire : seule
      // l'adresse du contrat, incluse dans le domaine EIP-712, fait la difference.
      expect(await tresorerieB.nonces(proprietaire.address)).to.equal(0);
      await expect(
        tresorerieB
          .connect(prestataire)
          .executerPaiement(prestataire.address, UN_ETHER, paiement.echeance, signature)
      ).to.be.revertedWith("Signature invalide");

      expect(await ethers.provider.getBalance(await tresorerieB.getAddress())).to.equal(DIX_ETHERS);
    });

    it("CORRECTION : une signature expiree est refusee", async function () {
      const { tresorerieA, proprietaire, prestataire } = await loadFixture(fixture);
      const { paiement, signature } = await autorisationInitiale(tresorerieA, proprietaire, prestataire);

      // On depasse l'echeance d'une seconde.
      await time.increaseTo(paiement.echeance + 1);
      await expect(
        tresorerieA
          .connect(prestataire)
          .executerPaiement(prestataire.address, UN_ETHER, paiement.echeance, signature)
      ).to.be.revertedWith("Signature expiree");

      // Repousser l'echeance ne sert a rien : elle fait partie du message signe.
      await expect(
        tresorerieA
          .connect(prestataire)
          .executerPaiement(prestataire.address, UN_ETHER, paiement.echeance + UN_AN, signature)
      ).to.be.revertedWith("Signature invalide");
    });

    it("CORRECTION : refuse une signature d'un autre signataire", async function () {
      const { tresorerieA, proprietaire, attaquant } = await loadFixture(fixture);

      const paiement = {
        destinataire: attaquant.address,
        montant: DIX_ETHERS,
        nonce: await tresorerieA.nonces(proprietaire.address),
        echeance: (await time.latest()) + UNE_HEURE,
      };
      // Signature parfaitement formee, mais par le mauvais compte.
      const signature = await signerSecurise(attaquant, tresorerieA, paiement);

      await expect(
        tresorerieA
          .connect(attaquant)
          .executerPaiement(attaquant.address, DIX_ETHERS, paiement.echeance, signature)
      ).to.be.revertedWith("Signature invalide");
    });

    it("refuse une signature dont le montant a ete modifie", async function () {
      const { tresorerieA, proprietaire, prestataire } = await loadFixture(fixture);
      const { paiement, signature } = await autorisationInitiale(tresorerieA, proprietaire, prestataire);

      // Le prestataire tente de transformer l'autorisation de 1 ETH en 10 ETH.
      await expect(
        tresorerieA
          .connect(prestataire)
          .executerPaiement(prestataire.address, DIX_ETHERS, paiement.echeance, signature)
      ).to.be.revertedWith("Signature invalide");
    });
  });
});
