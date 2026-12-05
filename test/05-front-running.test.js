// Tests de la vulnerabilite n°5 : front-running / ordre des transactions (SWC-114)
// Execution : npx hardhat test test/05-front-running.test.js
//
// Pour simuler la file d'attente publique (mempool), on desactive le minage
// automatique : les transactions envoyees restent en attente jusqu'a l'appel
// de `evm_mine`. Le noeud Hardhat range alors les transactions du bloc par
// pourboire decroissant (priority fee), comme le ferait un validateur.

const { expect } = require("chai");
const { ethers, network } = require("hardhat");
const { loadFixture, time } = require("@nomicfoundation/hardhat-toolbox/network-helpers");

const UN_ETHER = ethers.parseEther("1");
const REPONSE = "ethereum";
const EMPREINTE_REPONSE = ethers.id(REPONSE); // keccak256 de la reponse
const SECRET_HONNETE = ethers.id("secret du joueur honnete");
const SECRET_COPIEUR = ethers.id("secret du copieur");

// Limite de gaz fixee a la main : sans minage automatique, l'estimation du gaz
// se ferait sur un etat en attente et echouerait pour les transactions copiees.
const GAZ = 300_000n;
// Le joueur honnete paie un petit pourboire, le copieur un pourboire bien plus eleve.
const FRAIS_HONNETE = {
  gasLimit: GAZ,
  maxFeePerGas: ethers.parseUnits("100", "gwei"),
  maxPriorityFeePerGas: ethers.parseUnits("1", "gwei"),
};
const FRAIS_COPIEUR = {
  gasLimit: GAZ,
  maxFeePerGas: ethers.parseUnits("100", "gwei"),
  maxPriorityFeePerGas: ethers.parseUnits("50", "gwei"),
};

async function minageAutomatique(actif) {
  await network.provider.send("evm_setAutomine", [actif]);
}

async function minerUnBloc() {
  await network.provider.send("evm_mine");
}

// Le copieur observe le bloc en attente, repere la transaction envoyee au
// contrat cible et la renvoie a l'identique depuis son propre compte, avec un
// pourboire plus eleve.
async function copierTransactionEnAttente(copieur, adresseCible) {
  const blocEnAttente = await network.provider.send("eth_getBlockByNumber", ["pending", true]);
  const txVue = blocEnAttente.transactions.find(
    (tx) => tx.to && tx.to.toLowerCase() === adresseCible.toLowerCase()
  );
  expect(txVue, "aucune transaction en attente vers la cible").to.not.equal(undefined);

  return copieur.sendTransaction({ to: txVue.to, data: txVue.input, ...FRAIS_COPIEUR });
}

async function recu(tx) {
  return ethers.provider.getTransactionReceipt(tx.hash);
}

describe("5 - Front-running (ordre des transactions)", function () {
  function creerFixture(nomQuiz) {
    return async function fixture() {
      const [createur, joueur, copieur] = await ethers.getSigners();
      // Le premier compte (createur) deploie le quiz et y depose la recompense.
      const quiz = await ethers.deployContract(nomQuiz, [EMPREINTE_REPONSE], { value: UN_ETHER });
      return { quiz, createur, joueur, copieur };
    };
  }

  // Quoi qu'il arrive dans un test, on remet le minage automatique.
  afterEach(async function () {
    await minageAutomatique(true);
  });

  describe("QuizVulnerable", function () {
    const fixture = creerFixture("QuizVulnerable");

    it("fonctionne normalement pour un joueur honnete", async function () {
      const { quiz, joueur } = await loadFixture(fixture);

      await expect(quiz.connect(joueur).repondre("bitcoin")).to.be.revertedWith(
        "Mauvaise reponse"
      );
      await expect(quiz.connect(joueur).repondre(REPONSE)).to.changeEtherBalances(
        [quiz, joueur],
        [-UN_ETHER, UN_ETHER]
      );
      expect(await quiz.gagnant()).to.equal(joueur.address);
    });

    it("FAILLE : un copieur lit la reponse en attente et passe devant le joueur honnete", async function () {
      const { quiz, joueur, copieur } = await loadFixture(fixture);
      const adresseQuiz = await quiz.getAddress();

      await minageAutomatique(false);

      // 1) Le joueur honnete envoie la bonne reponse. La transaction attend.
      const txHonnete = await quiz.connect(joueur).repondre(REPONSE, FRAIS_HONNETE);

      // 2) Le copieur lit la transaction en attente (la reponse y est en clair)...
      const blocEnAttente = await network.provider.send("eth_getBlockByNumber", ["pending", true]);
      const reponseLue = quiz.interface.parseTransaction({
        data: blocEnAttente.transactions[0].input,
      }).args[0];
      expect(reponseLue).to.equal(REPONSE);

      // 3) ...et la renvoie a l'identique avec un pourboire 50 fois plus eleve.
      const txCopie = await copierTransactionEnAttente(copieur, adresseQuiz);

      // 4) Le bloc est mine : les deux transactions y entrent.
      await minerUnBloc();
      const recuHonnete = await recu(txHonnete);
      const recuCopie = await recu(txCopie);

      // Meme bloc, mais la copie est placee en premier grace a son pourboire.
      expect(recuCopie.blockNumber).to.equal(recuHonnete.blockNumber);
      expect(recuCopie.index).to.be.lessThan(recuHonnete.index);

      // La copie reussit, la transaction honnete echoue ("Quiz termine").
      expect(recuCopie.status).to.equal(1);
      expect(recuHonnete.status).to.equal(0);

      // Le copieur emporte la recompense.
      expect(await quiz.gagnant()).to.equal(copieur.address);
      expect(await ethers.provider.getBalance(adresseQuiz)).to.equal(0);
    });
  });

  describe("QuizSecurise", function () {
    const fixture = creerFixture("QuizSecurise");

    it("fonctionne normalement : engagement puis revelation apres le delai", async function () {
      const { quiz, joueur } = await loadFixture(fixture);

      // Phase 1 : le joueur calcule son empreinte (lecture locale) et l'engage.
      const empreinte = await quiz.calculerEngagement(REPONSE, SECRET_HONNETE, joueur.address);
      await expect(quiz.connect(joueur).engager(empreinte))
        .to.emit(quiz, "Engage")
        .withArgs(joueur.address, empreinte);

      // Revelation immediate : refusee.
      await expect(quiz.connect(joueur).reveler(REPONSE, SECRET_HONNETE)).to.be.revertedWith(
        "Revelation trop tot"
      );

      // Phase 2 : apres le delai, la revelation est acceptee et paie la recompense.
      await time.increase(await quiz.DELAI_REVELATION());
      await expect(quiz.connect(joueur).reveler(REPONSE, SECRET_HONNETE)).to.changeEtherBalances(
        [quiz, joueur],
        [-UN_ETHER, UN_ETHER]
      );
      expect(await quiz.gagnant()).to.equal(joueur.address);
    });

    it("refuse une mauvaise reponse et un engagement incoherent", async function () {
      const { quiz, joueur } = await loadFixture(fixture);

      const mauvaise = await quiz.calculerEngagement("bitcoin", SECRET_HONNETE, joueur.address);
      await quiz.connect(joueur).engager(mauvaise);
      await time.increase(await quiz.DELAI_REVELATION());

      // Revelation d'une autre reponse que celle engagee.
      await expect(quiz.connect(joueur).reveler(REPONSE, SECRET_HONNETE)).to.be.revertedWith(
        "Engagement invalide"
      );
      // Revelation coherente avec l'engagement, mais reponse fausse.
      await expect(quiz.connect(joueur).reveler("bitcoin", SECRET_HONNETE)).to.be.revertedWith(
        "Mauvaise reponse"
      );
    });

    it("CORRECTION : copier les transactions en attente ne permet pas de gagner", async function () {
      const { quiz, joueur, copieur } = await loadFixture(fixture);
      const adresseQuiz = await quiz.getAddress();

      await minageAutomatique(false);

      // --- Phase 1 : le copieur copie l'engagement du joueur, avec un pourboire plus eleve.
      const empreinte = await quiz.calculerEngagement(REPONSE, SECRET_HONNETE, joueur.address);
      const engagementHonnete = await quiz.connect(joueur).engager(empreinte, FRAIS_HONNETE);
      const engagementCopie = await copierTransactionEnAttente(copieur, adresseQuiz);
      await minerUnBloc();

      // Les deux engagements sont acceptes, la copie en premier...
      expect((await recu(engagementCopie)).index).to.be.lessThan((await recu(engagementHonnete)).index);
      // ...mais l'empreinte copiee contient l'adresse du JOUEUR, pas celle du copieur.
      expect((await quiz.engagements(copieur.address)).empreinte).to.equal(empreinte);

      await time.increase(await quiz.DELAI_REVELATION());

      // Avant toute revelation, le copieur ne connait ni la reponse ni le secret.
      // Meme s'il les connaissait, son engagement ne lui servirait a rien :
      await expect(
        quiz.connect(copieur).reveler.staticCall(REPONSE, SECRET_HONNETE)
      ).to.be.revertedWith("Engagement invalide");

      // --- Phase 2 : le joueur revele ; le copieur copie la revelation avec un pourboire plus eleve.
      const revelationHonnete = await quiz.connect(joueur).reveler(REPONSE, SECRET_HONNETE, FRAIS_HONNETE);
      const revelationCopie = await copierTransactionEnAttente(copieur, adresseQuiz);
      await minerUnBloc();

      const recuHonnete = await recu(revelationHonnete);
      const recuCopie = await recu(revelationCopie);

      // La copie passe toujours en premier dans le bloc... et echoue.
      expect(recuCopie.blockNumber).to.equal(recuHonnete.blockNumber);
      expect(recuCopie.index).to.be.lessThan(recuHonnete.index);
      expect(recuCopie.status).to.equal(0);
      expect(recuHonnete.status).to.equal(1);

      // Le joueur honnete gagne la recompense.
      expect(await quiz.gagnant()).to.equal(joueur.address);
      expect(await ethers.provider.getBalance(adresseQuiz)).to.equal(0);
    });

    it("CORRECTION : s'engager apres avoir lu la reponse est trop tard", async function () {
      const { quiz, joueur, copieur } = await loadFixture(fixture);
      const adresseQuiz = await quiz.getAddress();

      // Le joueur s'est engage normalement.
      await quiz
        .connect(joueur)
        .engager(await quiz.calculerEngagement(REPONSE, SECRET_HONNETE, joueur.address));
      await time.increase(await quiz.DELAI_REVELATION());

      await minageAutomatique(false);

      // Le joueur revele : la reponse devient lisible dans la transaction en attente.
      const revelationHonnete = await quiz.connect(joueur).reveler(REPONSE, SECRET_HONNETE, FRAIS_HONNETE);
      const blocEnAttente = await network.provider.send("eth_getBlockByNumber", ["pending", true]);
      const txVue = blocEnAttente.transactions.find((tx) => tx.to.toLowerCase() === adresseQuiz.toLowerCase());
      const [reponseLue] = quiz.interface.parseTransaction({ data: txVue.input }).args;

      // Le copieur s'engage avec la reponse lue et tente de reveler dans le meme bloc,
      // en payant un pourboire plus eleve pour passer devant.
      const empreinteCopieur = await quiz.calculerEngagement(reponseLue, SECRET_COPIEUR, copieur.address);
      const engagementCopieur = await quiz.connect(copieur).engager(empreinteCopieur, FRAIS_COPIEUR);
      const revelationCopieur = await quiz.connect(copieur).reveler(reponseLue, SECRET_COPIEUR, FRAIS_COPIEUR);
      await minerUnBloc();

      // Son engagement passe, mais sa revelation echoue : le delai n'est pas ecoule.
      expect((await recu(engagementCopieur)).status).to.equal(1);
      expect((await recu(revelationCopieur)).status).to.equal(0);
      expect((await recu(revelationHonnete)).status).to.equal(1);
      expect(await quiz.gagnant()).to.equal(joueur.address);
    });
  });
});
