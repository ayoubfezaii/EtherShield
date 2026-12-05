// Tests de la vulnerabilite n°6 : deni de service par appel externe en echec (SWC-113)
// Execution : npx hardhat test test/06-deni-de-service.test.js

const { expect } = require("chai");
const { ethers } = require("hardhat");
const { loadFixture } = require("@nomicfoundation/hardhat-toolbox/network-helpers");

const eth = (n) => ethers.parseEther(String(n));

describe("6 - Deni de service (appel externe en echec)", function () {
  // Deploie l'enchere demandee, puis le contrat bloqueur deploye par l'attaquant.
  function creerFixture(nomEnchere) {
    return async function fixture() {
      const [alice, bob, carole, attaquant] = await ethers.getSigners();

      const enchere = await ethers.deployContract(nomEnchere);
      const bloqueur = await ethers.deployContract(
        "AttaquantBlocage",
        [await enchere.getAddress()],
        attaquant
      );

      return { enchere, bloqueur, alice, bob, carole, attaquant };
    };
  }

  describe("EnchereVulnerable", function () {
    const fixture = creerFixture("EnchereVulnerable");

    it("fonctionne normalement : l'ancien meneur est rembourse", async function () {
      const { enchere, alice, bob } = await loadFixture(fixture);

      await enchere.connect(alice).encherir({ value: eth(1) });

      // Bob surencherit : Alice recupere immediatement son ETH.
      await expect(enchere.connect(bob).encherir({ value: eth(2) })).to.changeEtherBalances(
        [alice, enchere],
        [eth(1), eth(1)]
      );
      expect(await enchere.meneur()).to.equal(bob.address);

      // Une offre trop basse est refusee.
      await expect(enchere.connect(alice).encherir({ value: eth(2) })).to.be.revertedWith(
        "Offre trop basse"
      );
    });

    it("FAILLE : un contrat qui refuse les ethers bloque definitivement l'enchere", async function () {
      const { enchere, bloqueur, alice, bob, carole, attaquant } = await loadFixture(fixture);

      await enchere.connect(alice).encherir({ value: eth(1) });

      // Le contrat bloqueur devient meneur (Alice est remboursee normalement).
      await bloqueur.connect(attaquant).encherir({ value: eth(2) });
      expect(await enchere.meneur()).to.equal(await bloqueur.getAddress());

      // Toute nouvelle offre doit rembourser le bloqueur, qui refuse : elle echoue.
      await expect(enchere.connect(bob).encherir({ value: eth(3) })).to.be.revertedWith(
        "Remboursement impossible"
      );
      // Meme une offre cinq fois superieure ne passe pas.
      await expect(enchere.connect(carole).encherir({ value: eth(10) })).to.be.revertedWith(
        "Remboursement impossible"
      );

      // L'enchere est figee : le bloqueur reste meneur avec 2 ETH.
      expect(await enchere.meneur()).to.equal(await bloqueur.getAddress());
      expect(await enchere.meilleureOffre()).to.equal(eth(2));
    });
  });

  describe("EnchereSecurisee", function () {
    const fixture = creerFixture("EnchereSecurisee");

    it("fonctionne normalement : offres successives et retrait des remboursements", async function () {
      const { enchere, alice, bob } = await loadFixture(fixture);

      await enchere.connect(alice).encherir({ value: eth(1) });
      await enchere.connect(bob).encherir({ value: eth(2) });
      await enchere.connect(alice).encherir({ value: eth(3) });

      // Les offres depassees sont creditees, pas envoyees.
      expect(await enchere.remboursements(alice.address)).to.equal(eth(1));
      expect(await enchere.remboursements(bob.address)).to.equal(eth(2));
      expect(await enchere.meneur()).to.equal(alice.address);

      // Chacun retire lui-meme ses fonds.
      await expect(enchere.connect(alice).retirerRemboursement()).to.changeEtherBalances(
        [enchere, alice],
        [-eth(1), eth(1)]
      );
      await expect(enchere.connect(bob).retirerRemboursement())
        .to.emit(enchere, "Remboursement")
        .withArgs(bob.address, eth(2));

      // Un second retrait ne rend rien de plus.
      await expect(enchere.connect(bob).retirerRemboursement()).to.be.revertedWith(
        "Rien a retirer"
      );
      await expect(enchere.connect(bob).encherir({ value: eth(3) })).to.be.revertedWith(
        "Offre trop basse"
      );
    });

    it("CORRECTION : le contrat bloqueur ne peut plus empecher les nouvelles offres", async function () {
      const { enchere, bloqueur, bob, carole, attaquant } = await loadFixture(fixture);

      await bloqueur.connect(attaquant).encherir({ value: eth(2) });
      expect(await enchere.meneur()).to.equal(await bloqueur.getAddress());

      // Les nouvelles offres passent : le bloqueur est simplement credite.
      await enchere.connect(bob).encherir({ value: eth(3) });
      await enchere.connect(carole).encherir({ value: eth(4) });

      expect(await enchere.meneur()).to.equal(carole.address);
      expect(await enchere.meilleureOffre()).to.equal(eth(4));
      expect(await enchere.remboursements(await bloqueur.getAddress())).to.equal(eth(2));
    });

    it("CORRECTION : les encherisseurs depasses retirent leurs fonds malgre le bloqueur", async function () {
      const { enchere, bloqueur, alice, bob, carole, attaquant } = await loadFixture(fixture);

      await enchere.connect(alice).encherir({ value: eth(1) });
      await bloqueur.connect(attaquant).encherir({ value: eth(2) });
      await enchere.connect(bob).encherir({ value: eth(3) });
      await enchere.connect(carole).encherir({ value: eth(4) });

      // Alice et Bob recuperent leurs offres depassees.
      await expect(enchere.connect(alice).retirerRemboursement()).to.changeEtherBalance(
        alice,
        eth(1)
      );
      await expect(enchere.connect(bob).retirerRemboursement()).to.changeEtherBalance(bob, eth(3));

      // Le bloqueur ne peut pas recevoir ses 2 ETH : il ne bloque que lui-meme.
      await expect(bloqueur.connect(attaquant).retirerRemboursement()).to.be.revertedWith(
        "Echec envoi"
      );
      expect(await enchere.remboursements(await bloqueur.getAddress())).to.equal(eth(2));

      // Reste dans le contrat : l'offre de Carole (4) + le credit du bloqueur (2).
      expect(await ethers.provider.getBalance(await enchere.getAddress())).to.equal(eth(6));
    });
  });
});
