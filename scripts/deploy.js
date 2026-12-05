// Script de deploiement EtherShield
//
// Deploie chaque contrat vulnerable et sa version corrigee sur un noeud Hardhat local.
//
// Utilisation (deux terminaux) :
//   1) npx hardhat node                                       -> demarre le noeud local
//   2) npx hardhat run scripts/deploy.js --network localhost  -> deploie les contrats
//
// Sans `--network localhost`, le script s'execute sur un reseau Hardhat temporaire
// en memoire, qui disparait a la fin du script (utile pour verifier qu'il fonctionne).

const hre = require("hardhat");
const { ethers } = hre;

// Garde-fou : ce laboratoire contient des contrats volontairement vulnerables.
// On refuse tout reseau autre que le reseau Hardhat local (chainId 31337).
const CHAIN_ID_HARDHAT = 31337n;

// Parametres de demonstration des quiz (faille n°5) : empreinte keccak256 de la
// reponse attendue et recompense fictive deposee au deploiement.
const QUIZ_EMPREINTE_REPONSE = ethers.id("ethereum");
const QUIZ_RECOMPENSE = ethers.parseEther("1");

// Les 6 paires de contrats du laboratoire : [vulnerable, corrige].
// `args` (facultatif) : arguments du constructeur ; `valeur` (facultatif) :
// ethers envoyes avec le deploiement.
const PAIRES = [
  { faille: "1. Reentrance", vulnerable: "BanqueVulnerable", corrige: "BanqueSecurisee" },
  { faille: "2. Controle d'acces", vulnerable: "CoffreVulnerable", corrige: "CoffreSecurise" },
  { faille: "3. tx.origin", vulnerable: "PortefeuilleVulnerable", corrige: "PortefeuilleSecurise" },
  { faille: "4. Rejeu de signature", vulnerable: "TresorerieVulnerable", corrige: "TresorerieSecurisee" },
  {
    faille: "5. Front-running",
    vulnerable: "QuizVulnerable",
    corrige: "QuizSecurise",
    args: [QUIZ_EMPREINTE_REPONSE],
    valeur: QUIZ_RECOMPENSE,
  },
  { faille: "6. Deni de service", vulnerable: "EnchereVulnerable", corrige: "EnchereSecurisee" },
];

// Deploie un contrat par son nom, attend sa confirmation et renvoie son adresse.
// `args` : arguments du constructeur ; `valeur` : ethers envoyes au deploiement.
async function deployer(nom, args = [], valeur = 0n) {
  const contrat = await ethers.deployContract(nom, args, { value: valeur });
  await contrat.waitForDeployment();
  return contrat.getAddress();
}

async function main() {
  const { chainId } = await ethers.provider.getNetwork();
  if (chainId !== CHAIN_ID_HARDHAT) {
    throw new Error(
      `Reseau refuse (chainId ${chainId}). Ce laboratoire ne se deploie que sur le reseau Hardhat local.`
    );
  }

  // Le premier compte de test du noeud sert de deployeur (et devient proprietaire
  // du coffre, des portefeuilles et des tresoreries ; il finance aussi les quiz).
  const [deployeur] = await ethers.getSigners();
  console.log(`Reseau     : ${hre.network.name} (chainId ${chainId})`);
  console.log(`Deployeur  : ${deployeur.address}`);
  console.log("");

  // Deploiement paire par paire ; on garde les adresses pour le tableau final.
  const tableau = [];
  for (const paire of PAIRES) {
    tableau.push({
      Faille: paire.faille,
      "Contrat vulnerable": paire.vulnerable,
      "Adresse vulnerable": await deployer(paire.vulnerable, paire.args, paire.valeur),
      "Contrat corrige": paire.corrige,
      "Adresse corrige": await deployer(paire.corrige, paire.args, paire.valeur),
    });
  }

  console.table(tableau);
  console.log(`\n${tableau.length * 2} contrats deployes.`);
}

// Point d'entree : en cas d'erreur, on l'affiche et on termine avec un code d'echec.
main().catch((erreur) => {
  console.error(erreur);
  process.exitCode = 1;
});
