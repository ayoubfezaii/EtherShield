# EtherShield — Laboratoire de sécurité des smart contracts Ethereum

[![Pipeline](https://github.com/ayoubfezaii/diploma-verification-blockchain/actions/workflows/pipeline.yml/badge.svg)](https://github.com/ayoubfezaii/diploma-verification-blockchain/actions/workflows/pipeline.yml)

Projet du module Blockchain (TEK-UP, ING-4-SSIR).

EtherShield est un laboratoire pédagogique qui reproduit six vulnérabilités classiques des smart contracts Solidity. Pour chacune, il fournit le contrat vulnérable, le contrat corrigé et des tests Hardhat qui démontrent la faille puis vérifient que la correction tient.

> **Avertissement.** Les contrats des dossiers `contracts/vulnerable` et `contracts/attackers` sont volontairement dangereux. Ils ne doivent être exécutés que sur le réseau local Hardhat, avec ses comptes de test. Aucun fonds réel ni réseau public n'est utilisé.

## Les six vulnérabilités

| # | Vulnérabilité | Référence | Sévérité | Contrat vulnérable | Contrat corrigé | Contrat d'attaque |
|---|---|---|---|---|---|---|
| 1 | Réentrance | SWC-107 | Critique | `BanqueVulnerable` | `BanqueSecurisee` | `AttaquantReentrance` |
| 2 | Contrôle d'accès manquant | SWC-105 / SWC-106 | Critique | `CoffreVulnerable` | `CoffreSecurise` | aucun (un simple compte suffit) |
| 3 | Authentification par `tx.origin` | SWC-115 | Élevée | `PortefeuilleVulnerable` | `PortefeuilleSecurise` | `AttaquantPhishing` |
| 4 | Rejeu de signature | SWC-121 | Élevée | `TresorerieVulnerable` | `TresorerieSecurisee` | aucun (la signature suffit) |
| 5 | Front-running (ordre des transactions) | SWC-114 | Moyenne | `QuizVulnerable` | `QuizSecurise` | aucun (un compte qui copie la transaction) |
| 6 | Déni de service par appel externe en échec | SWC-113 | Élevée | `EnchereVulnerable` | `EnchereSecurisee` | `AttaquantBlocage` |

En une phrase chacune, les trois dernières :

- **Rejeu de signature** : la trésorerie vérifie la signature du propriétaire mais ne retient pas qu'elle a déjà servi ; le message signé ne contient ni l'adresse du contrat ni le chainId. Une autorisation de 1 ETH peut donc être rejouée jusqu'à vider la trésorerie, ou sur une autre trésorerie. Correction : nonce, échéance et domaine EIP-712 (`EIP712`, `ECDSA` et `Nonces` d'OpenZeppelin).
- **Front-running** : le premier qui envoie la bonne réponse au quiz gagne, mais la réponse est lisible dans la transaction en attente. Un copieur la renvoie avec un pourboire plus élevé et passe devant. Correction : schéma engagement-révélation (commit-reveal) lié à l'adresse du joueur.
- **Déni de service** : l'enchère rembourse l'ancien meneur et exige que ce remboursement réussisse. Un contrat qui refuse les ethers devient meneur et plus personne ne peut surenchérir. Correction : remboursements « pull », chacun retire ses propres fonds (`ReentrancyGuard` d'OpenZeppelin).

L'explication détaillée de chaque faille (mécanisme, impact, correction) se trouve dans [docs/rapport.md](docs/rapport.md).

## Structure du projet

```text
contracts/
  vulnerable/   contrats contenant volontairement une faille
  fixed/        versions corrigées
  attackers/    contrats d'attaque utilisés par les tests
  audit/        auditeur on-chain EtherShieldAuditor et ses six modules
test/
  01-reentrance.test.js
  02-controle-acces.test.js
  03-tx-origin.test.js
  04-rejeu-signature.test.js
  05-front-running.test.js
  06-deni-de-service.test.js
  07-auditeur-onchain.test.js
scripts/
  deploy.js        déploiement des contrats sur un nœud Hardhat local
  audit-onchain.js audit on-chain : rejoue toutes les attaques depuis un contrat
  lib/preparer-audit.js  préparation hors chaîne de l'audit (partagée avec le test 07)
docs/
  rapport.md    rapport détaillé (dont l'audit Slither et l'auditeur on-chain)
  demo.md       script de la démonstration de 10 minutes
.github/workflows/
  pipeline.yml  intégration continue : tests, rapport de gaz, audit on-chain, Slither
gas-report.txt  rapport de gaz, régénéré à chaque exécution des tests
```

## Prérequis

- Node.js 20 ou plus récent
- npm

## Installation

```bash
npm install
```

Cette commande installe aussi `@openzeppelin/contracts`, figé en version 5.4.0. Les versions 5.5 et suivantes utilisent l'instruction `mcopy` (mise à jour Cancun), que le compilateur Solidity 0.8.24 refuse avec la cible EVM par défaut du projet.

## Lancer les tests

Tous les tests :

```bash
npx hardhat test
```

Une seule vulnérabilité :

```bash
npx hardhat test test/01-reentrance.test.js
npx hardhat test test/02-controle-acces.test.js
npx hardhat test test/03-tx-origin.test.js
npx hardhat test test/04-rejeu-signature.test.js
npx hardhat test test/05-front-running.test.js
npx hardhat test test/06-deni-de-service.test.js
npx hardhat test test/07-auditeur-onchain.test.js
```

Hardhat compile les contrats, démarre une blockchain locale en mémoire, exécute les tests puis l'arrête. Rien n'est déployé ailleurs.

Les tests de front-running désactivent temporairement le minage automatique (`evm_setAutomine`) pour laisser des transactions en attente, puis le réactivent après chaque test.

Résultat attendu : 47 tests réussis.

```
  1 - Reentrance
    BanqueVulnerable
      √ fonctionne normalement pour un client honnete
      √ FAILLE : l'attaquant vide la banque avec une mise de 1 ETH
    BanqueSecurisee
      √ fonctionne normalement pour un client honnete
      √ CORRECTION : la meme attaque echoue et les fonds restent intacts

  2 - Controle d'acces manquant
    CoffreVulnerable
      √ FAILLE : n'importe qui peut se nommer proprietaire puis vider le coffre
    CoffreSecurise
      √ CORRECTION : un inconnu ne peut pas changer le proprietaire
      √ CORRECTION : un inconnu ne peut pas vider le coffre
      √ le proprietaire legitime peut retirer et transmettre la propriete
      √ refuse l'adresse zero comme nouveau proprietaire

  3 - Authentification par tx.origin
    PortefeuilleVulnerable
      √ fonctionne normalement quand le proprietaire appelle directement
      √ refuse un appel direct de l'attaquant
      √ FAILLE : le portefeuille est vide si le proprietaire appelle le contrat piege
    PortefeuilleSecurise
      √ fonctionne normalement quand le proprietaire appelle directement
      √ CORRECTION : le meme hameconnage echoue et les fonds restent intacts
      √ refuse l'adresse zero comme destinataire

  4 - Rejeu de signature
    TresorerieVulnerable
      √ fonctionne normalement pour un paiement autorise
      √ FAILLE : la meme signature est rejouee jusqu'a vider la tresorerie
      √ FAILLE : la signature est rejouee sur une autre instance du contrat
      √ FAILLE : une signature ancienne n'expire jamais
      √ refuse une signature d'un autre signataire
    TresorerieSecurisee
      √ fonctionne normalement : paiements successifs avec des nonces croissants
      √ CORRECTION : la meme signature ne peut pas etre rejouee
      √ CORRECTION : la signature est refusee par une autre instance du contrat
      √ CORRECTION : une signature expiree est refusee
      √ CORRECTION : refuse une signature d'un autre signataire
      √ refuse une signature dont le montant a ete modifie

  5 - Front-running (ordre des transactions)
    QuizVulnerable
      √ fonctionne normalement pour un joueur honnete
      √ FAILLE : un copieur lit la reponse en attente et passe devant le joueur honnete
    QuizSecurise
      √ fonctionne normalement : engagement puis revelation apres le delai
      √ refuse une mauvaise reponse et un engagement incoherent
      √ CORRECTION : copier les transactions en attente ne permet pas de gagner
      √ CORRECTION : s'engager apres avoir lu la reponse est trop tard

  6 - Deni de service (appel externe en echec)
    EnchereVulnerable
      √ fonctionne normalement : l'ancien meneur est rembourse
      √ FAILLE : un contrat qui refuse les ethers bloque definitivement l'enchere
    EnchereSecurisee
      √ fonctionne normalement : offres successives et retrait des remboursements
      √ CORRECTION : le contrat bloqueur ne peut plus empecher les nouvelles offres
      √ CORRECTION : les encherisseurs depasses retirent leurs fonds malgre le bloqueur

  7 - Auditeur on-chain (EtherShieldAuditor)
    √ lance l'audit complet et stocke un constat par vulnerabilite
    √ summary() : 6 failles confirmees et 6 corrections validees
    √ chaque constat contient les bons champs
    √ emet un evenement FindingReported par constat, puis AuditTermine
    √ rend l'ETH fictif restant a l'appelant
    √ renderReport() rend un rapport texte lisible
    √ tient dans une seule transaction, loin des limites de gaz
    √ refuse un second audit et des fonds insuffisants
    √ module tx.origin : l'audit doit etre lance par le proprietaire des portefeuilles
    √ detecte une correction inefficace (fixBlocksExploit = false)

  47 passing
```

## Audit on-chain (EtherShieldAuditor)

En plus des tests JavaScript, un contrat Solidity, `EtherShieldAuditor`, rejoue toutes les attaques **depuis la blockchain**. Pour chaque vulnérabilité, un module déploie le contrat vulnérable et rejoue l'attaque (faille confirmée), déploie le contrat corrigé et rejoue la même attaque dans un `try/catch` (correction validée), puis renvoie un constat structuré (`Finding`). L'auditeur stocke les six constats on-chain, émet un événement `FindingReported` pour chacun et produit un rapport texte en français (`renderReport()`).

```bash
npx hardhat run scripts/audit-onchain.js                     # réseau en mémoire
npx hardhat run scripts/audit-onchain.js --network localhost # nœud local (npx hardhat node)
```

Le script refuse tout autre réseau que le réseau Hardhat local (chainId 31337). Il prépare d'abord hors chaîne ce qu'un contrat ne peut pas faire seul : déployer les portefeuilles `tx.origin` avec le compte qui lancera l'audit, signer les autorisations de paiement (un contrat n'a pas de clé privée), engager la réponse du quiz corrigé et avancer l'horloge du réseau local. Il lance ensuite `runFullAudit()` avec 30 ETH fictifs, affiche le rapport et se termine en échec si une faille n'est pas confirmée ou si une correction ne bloque pas son attaque.

Résultat attendu :

```text
Synthese : 6 failles auditees, 6 confirmees sur les versions vulnerables, 6 corrections validees.
...
  Gaz de runFullAudit()   : 10600998 (17.7 % de la limite de bloc de 60000000)

SUCCES : toutes les failles sont confirmees et toutes les corrections bloquent leur attaque.
```

À savoir : pour le front-running, l'auditeur **simule** l'ordre des transactions (le copieur est exécuté avant le joueur honnête dans la même transaction) ; la vraie démonstration avec la mempool reste le test 05. L'auditeur ne rejoue que des scénarios connus : il ne découvre pas de nouvelles failles. Détails et limites dans la section « Auditeur on-chain » de [docs/rapport.md](docs/rapport.md).

## Nœud local : démarrer, déployer, tester

Par défaut, `npx hardhat test` utilise une blockchain temporaire en mémoire. Pour travailler sur un nœud local persistant (utile pour la démonstration, car chaque transaction s'affiche en direct), utiliser deux terminaux.

**1. Démarrer le nœud** (terminal 1, à laisser ouvert) :

```bash
npx hardhat node
```

Le nœud écoute sur `http://127.0.0.1:8545` et fournit 20 comptes de test avec 10 000 ETH fictifs chacun. Il s'arrête avec `Ctrl+C`, et tout son état est alors perdu.

**2. Déployer les contrats** (terminal 2) :

```bash
npx hardhat run scripts/deploy.js --network localhost
```

Le script déploie les 6 contrats vulnérables et les 6 contrats corrigés, puis affiche leurs adresses. Les deux quiz sont créés avec la réponse « ethereum » et une récompense fictive de 1 ETH. Il refuse de s'exécuter sur un autre réseau que le réseau Hardhat local (chainId 31337).

**3. Lancer les tests sur ce nœud** (terminal 2) :

```bash
npx hardhat test --network localhost                   # tous les tests
npx hardhat test --network localhost --grep FAILLE     # seulement les attaques sur les versions vulnérables
npx hardhat test --network localhost --grep CORRECTION # seulement les attaques bloquées par les correctifs
```

Les tests déploient leurs propres contrats : ils ne dépendent pas de l'étape 2.

Remarque : un lancement avec `--grep` réécrit `gas-report.txt` avec un rapport partiel. Relancer `npx hardhat test` sans option pour retrouver le rapport complet.

## Intégration continue

Le workflow [.github/workflows/pipeline.yml](.github/workflows/pipeline.yml) s'exécute à chaque push (et peut être relancé à la main depuis l'onglet Actions). Il comporte deux jobs :

| Job | Étapes | Artefact produit |
|---|---|---|
| Compilation et tests | `npm ci`, `npx hardhat compile`, `npx hardhat test` avec le rapport de gaz, puis l'audit on-chain (`npx hardhat run scripts/audit-onchain.js`) | `rapport-gaz` (`gas-report.txt`) |
| Audit Slither | analyse statique avec `crytic/slither-action` | `rapport-slither` (`slither-report.md`) |

Les rapports de gaz et Slither sont aussi affichés dans le résumé de chaque exécution, tout comme le rapport de l'audit on-chain. L'étape « Audit on-chain (EtherShieldAuditor) » fait échouer le job si une faille n'est pas confirmée ou si une correction ne bloque pas son attaque. Slither est configuré pour ne pas faire échouer le pipeline (`fail-on: none`) : les contrats vulnérables doivent produire des alertes, c'est le but du laboratoire. Les résultats sont analysés dans la section « Audit Slither » de [docs/rapport.md](docs/rapport.md).

## Démonstration

Le déroulé de la démonstration de 10 minutes se trouve dans [docs/demo.md](docs/demo.md).

## Comment lire les tests

- Un test préfixé `FAILLE` réussit lorsque l'attaque **fonctionne** sur le contrat vulnérable : il prouve que la faille existe.
- Un test préfixé `CORRECTION` réussit lorsque la même attaque **échoue** sur le contrat corrigé.
- Les autres tests vérifient que l'usage légitime continue de fonctionner.

## Analyse du gaz

Le rapport de gaz (`hardhat-gas-reporter`) est activé dans `hardhat.config.js`. Chaque exécution de `npx hardhat test` réécrit le fichier `gas-report.txt` à la racine du projet. Le tableau n'est plus affiché dans le terminal.

Mesures : Solidity 0.8.24, optimiseur désactivé, réseau local Hardhat.

| Vulnérabilité | Opération | Version vulnérable (gaz) | Version corrigée (gaz) | Écart |
|---|---|---:|---:|---:|
| 1. Réentrance | Déploiement de la banque | 414 846 | 466 344 | +51 498 (+12,4 %) |
| | `deposer()` | 45 182 | 45 182 | 0 |
| | `retirer()` | 30 299 | 46 152 | +15 853 (+52,3 %) |
| 2. Contrôle d'accès | Déploiement du coffre | 447 348 | 524 559 | +77 211 (+17,3 %) |
| | `deposer()` | 22 757 | 22 757 | 0 |
| | `changerProprietaire()` | 28 676 | 28 866 | +190 (+0,7 %) |
| | `retirerTout()` | 32 368 | 32 368 | 0 |
| 3. `tx.origin` | Déploiement du portefeuille | 345 024 | 369 148 | +24 124 (+7,0 %) |
| | `transferer()` | 35 580 | 33 482 | −2 098 (−5,9 %) |
| 4. Rejeu de signature | Déploiement de la trésorerie | 688 144 | 1 320 017 | +631 873 (+91,8 %) |
| | `executerPaiement()`, 1er paiement | 40 355 | 63 731 | +23 376 (+57,9 %) |
| | `executerPaiement()`, paiements suivants | 40 355 | 46 643 | +6 288 (+15,6 %) |
| 5. Front-running | Déploiement du quiz | 433 179 | 855 150 | +421 971 (+97,4 %) |
| | Gagner : `repondre()` / `engager()` + `reveler()` | 53 435 | 70 121 + 55 949 = 126 070 | +72 635 (+135,9 %) |
| 6. Déni de service | Déploiement de l'enchère | 308 787 | 529 033 | +220 246 (+71,3 %) |
| | `encherir()`, première offre | 67 355 | 67 273 | −82 (−0,1 %) |
| | `encherir()`, surenchère | 42 767 | 55 714 | +12 947 (+30,3 %) |
| | `retirerRemboursement()` (version corrigée seulement) | — | 32 742 | — |

Pourquoi ces écarts :

- **Réentrance : plus cher.** Le verrou anti-réentrance écrit deux fois dans le stockage du contrat à chaque retrait, et l'écriture dans le stockage est l'opération la plus chère de l'EVM. Le contrat contient aussi plus de code, donc son déploiement coûte plus. Le surcoût est justifié : environ 16 000 gaz par retrait, contre le vol de tous les fonds.
- **Contrôle d'accès : presque identique.** La correction ajoute deux vérifications simples (190 gaz) et un peu de code au déploiement. Le surcoût est négligeable par rapport à la perte du contrat.
- **`tx.origin` : moins cher à l'usage.** Lire `msg.sender` coûte le même prix que lire `tx.origin`. Le propriétaire déclaré `immutable` (ajouté après l'audit Slither) évite une lecture en stockage : chaque transfert coûte 2 098 gaz de moins. Seul le déploiement coûte un peu plus, à cause du code ajouté.
- **Rejeu de signature : plus cher.** Le nonce est écrit dans le stockage à chaque paiement ; la première écriture (de 0 à 1) coûte 20 000 gaz, les suivantes beaucoup moins. Le calcul de l'empreinte EIP-712 et le code d'OpenZeppelin alourdissent aussi le déploiement.
- **Front-running : nettement plus cher.** Gagner demande deux transactions au lieu d'une (chacune paie 21 000 gaz de base), et l'engagement occupe deux emplacements de stockage.
- **Déni de service : plus cher à la surenchère.** Au lieu d'un simple envoi, l'ancienne offre est inscrite dans le stockage, puis l'enchérisseur dépassé paie lui-même son retrait. En contrepartie, plus personne ne peut bloquer l'enchère.

Exemple de conversion en ETH, avec la formule du cours `frais = gaz utilisé × (frais de base + pourboire)`, un frais de base de 10 gwei et un pourboire de 2 gwei, pour un retrait sur la banque corrigée (46 152 gaz) :

```
46 152 × (10 + 2) = 553 824 gwei = 0,000553824 ETH
```

Le même retrait sur la banque vulnérable coûte 30 299 × 12 = 363 588 gwei, soit 0,000363588 ETH. La protection coûte donc 0,000190236 ETH de plus par retrait.

L'analyse complète se trouve dans la section « Analyse du gaz » de [docs/rapport.md](docs/rapport.md).

## Environnement technique

- Hardhat 2 avec `@nomicfoundation/hardhat-toolbox` (ethers v6, Mocha, Chai)
- Solidity 0.8.24
- OpenZeppelin Contracts 5.4.0 (`EIP712`, `ECDSA`, `MessageHashUtils`, `Nonces`, `ReentrancyGuard`)
- GitHub Actions et Slither (Trail of Bits) pour l'intégration continue et l'audit statique
