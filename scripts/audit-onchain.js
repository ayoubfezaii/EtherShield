// Audit on-chain EtherShield
//
// Prepare hors chaine ce qui doit l'etre (portefeuilles tx.origin, signatures,
// engagement du quiz), deploie les 6 modules et l'auditeur, lance runFullAudit()
// avec l'ETH fictif necessaire, puis affiche le rapport rendu par le contrat.
//
// Utilisation :
//   npx hardhat run scripts/audit-onchain.js                     -> reseau Hardhat en memoire
//   npx hardhat run scripts/audit-onchain.js --network localhost -> noeud local (npx hardhat node)
//
// Code de sortie 1 si une faille n'est pas confirmee ou si une correction ne
// bloque pas son attaque : le pipeline d'integration continue echoue alors.

const hre = require("hardhat");
const { ethers } = hre;
const { preparerAudit } = require("./lib/preparer-audit");

// Garde-fou identique a scripts/deploy.js : reseau Hardhat local uniquement.
const CHAIN_ID_HARDHAT = 31337n;

async function main() {
  const { chainId } = await ethers.provider.getNetwork();
  if (chainId !== CHAIN_ID_HARDHAT) {
    throw new Error(
      `Reseau refuse (chainId ${chainId}). L'audit on-chain ne s'execute que sur le reseau Hardhat local.`
    );
  }

  console.log(`Reseau : ${hre.network.name} (chainId ${chainId})`);
  console.log("Preparation hors chaine (portefeuilles, signatures, engagement du quiz)...");
  const { auditeur, auditeurEOA } = await preparerAudit(hre);
  console.log(`Auditeur : ${await auditeur.getAddress()}`);
  console.log(`Compte   : ${auditeurEOA.address}`);

  const fonds = await auditeur.fondsRequis();
  console.log(`Lancement de runFullAudit() avec ${ethers.formatEther(fonds)} ETH fictifs...\n`);

  const recu = await (await auditeur.connect(auditeurEOA).runFullAudit({ value: fonds })).wait();
  const bloc = await ethers.provider.getBlock(recu.blockNumber);

  console.log(await auditeur.renderReport());

  const [total, confirmees, corrigees] = await auditeur.summary();
  const evenement = recu.logs
    .map((log) => {
      try {
        return auditeur.interface.parseLog(log);
      } catch {
        return null;
      }
    })
    .find((e) => e && e.name === "AuditTermine");

  console.log("Resume");
  console.log(`  Failles auditees        : ${total}`);
  console.log(`  Failles confirmees      : ${confirmees}/${total}`);
  console.log(`  Corrections validees    : ${corrigees}/${total}`);
  console.log(`  ETH fictif rendu        : ${ethers.formatEther(evenement.args.fondsRendus)} ETH`);
  console.log(
    `  Gaz de runFullAudit()   : ${recu.gasUsed} (${((Number(recu.gasUsed) * 100) / Number(bloc.gasLimit)).toFixed(1)} % de la limite de bloc de ${bloc.gasLimit})`
  );

  if (total === 0n || confirmees !== total || corrigees !== total) {
    console.error("\nECHEC : au moins une faille n'est pas confirmee ou une correction ne bloque pas son attaque.");
    process.exitCode = 1;
  } else {
    console.log("\nSUCCES : toutes les failles sont confirmees et toutes les corrections bloquent leur attaque.");
  }
}

main().catch((erreur) => {
  console.error(erreur);
  process.exitCode = 1;
});
