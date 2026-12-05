# EtherShield — Script de démonstration (10 minutes)

Démonstration en direct du laboratoire : une faille exploitée, sa correction, puis l'audit automatique.

## Avant la démonstration (à préparer la veille)

- [ ] `npm install` fait, `npx hardhat test` affiche **47 passing** et `npx hardhat run scripts/audit-onchain.js` se termine par **SUCCES**.
- [ ] La dernière exécution du workflow **Pipeline** est verte sur GitHub (onglet Actions).
- [ ] Le rapport Slither a été téléchargé (artefact `rapport-slither`), au cas où il n'y aurait pas d'internet.
- [ ] Deux terminaux ouverts à la racine du projet, police agrandie.
- [ ] Dans l'éditeur, deux onglets ouverts : `contracts/vulnerable/BanqueVulnerable.sol` et `contracts/fixed/BanqueSecurisee.sol`.
- [ ] Dans le navigateur, un onglet sur la page Actions du dépôt.

## Déroulé

### 0:00 – 1:00 · Présentation (1 min)

À dire :

> EtherShield est un laboratoire de sécurité des smart contracts. Il reproduit six failles classiques : la réentrance, le contrôle d'accès manquant, l'authentification par `tx.origin`, le rejeu de signature, le front-running et le déni de service par appel externe en échec. Pour chacune, j'ai un contrat vulnérable, un contrat corrigé et des tests qui prouvent la faille puis la correction. Tout tourne sur un réseau local, avec des fonds fictifs.

### 1:00 – 2:00 · Démarrer le nœud local (1 min)

Terminal 1 :

```bash
npx hardhat node
```

À montrer : la liste des 20 comptes de test, chacun avec 10 000 ETH fictifs, et l'adresse `http://127.0.0.1:8545`.

À dire :

> C'est une blockchain Ethereum complète, mais locale. Ce terminal va afficher chaque transaction en direct.

Laisser ce terminal visible pendant toute la suite.

### 2:00 – 3:00 · Déployer les contrats (1 min)

Terminal 2 :

```bash
npx hardhat run scripts/deploy.js --network localhost
```

À montrer : le tableau des 12 adresses (6 contrats vulnérables, 6 corrigés), puis les transactions de déploiement qui apparaissent dans le terminal 1.

### 3:00 – 5:30 · Exploiter la faille (2 min 30)

Terminal 2 :

```bash
npx hardhat test --network localhost --grep FAILLE
```

À montrer : **8 passing**, au moins un test `FAILLE` par vulnérabilité (trois pour le rejeu de signature). Les transactions d'attaque défilent dans le terminal 1.

À dire :

> Ces tests réussissent parce que l'attaque réussit. Prenons la réentrance en détail.

Ouvrir `BanqueVulnerable.sol`, fonction `retirer()`, et expliquer :

1. La banque envoie les ethers **avant** de remettre le solde à zéro.
2. L'attaquant est un contrat : sa fonction `receive()` s'exécute à la réception et rappelle `retirer()`.
3. Le solde n'étant pas encore à zéro, la banque paie encore, et ainsi de suite.
4. Résultat du test : avec 1 ETH de mise, l'attaquant récupère les 5 ETH d'Alice et Bob en une seule transaction. `retirer()` a été rappelée 5 fois.

En une phrase chacune, les autres failles :

- **Coffre** : `changerProprietaire()` n'a aucune vérification, n'importe qui se nomme propriétaire puis vide le coffre.
- **Portefeuille** : il vérifie `tx.origin`, donc un contrat piège appelé par le propriétaire peut vider le portefeuille.
- **Trésorerie** : une signature du propriétaire « payer 1 ETH » est acceptée autant de fois qu'on la soumet, et sur une autre trésorerie : le prestataire la rejoue dix fois et vide la caisse.
- **Quiz** : la bonne réponse est lisible dans la transaction en attente ; un copieur la renvoie avec un pourboire plus élevé, passe devant dans le bloc et gagne la récompense.
- **Enchère** : un contrat qui refuse les ethers devient meneur ; comme le remboursement de l'ancien meneur doit réussir, plus personne ne peut surenchérir.

Option si le temps le permet (30 s, à prendre sur l'étape 7:00 – 7:30) : lancer `npx hardhat test test/05-front-running.test.js` et montrer, dans le test `FAILLE`, que la transaction copiée est envoyée **après** celle du joueur honnête mais exécutée **avant** dans le même bloc.

### 5:30 – 7:00 · Montrer la correction (1 min 30)

Terminal 2 :

```bash
git diff --no-index contracts/vulnerable/BanqueVulnerable.sol contracts/fixed/BanqueSecurisee.sol
```

À montrer dans la différence :

1. Le solde est remis à zéro **avant** l'envoi (patron Checks-Effects-Interactions).
2. Le modificateur `nonReentrant` bloque tout rappel pendant l'exécution.

Puis rejouer les mêmes attaques sur les versions corrigées :

```bash
npx hardhat test --network localhost --grep CORRECTION
```

À montrer : **12 passing**. Les attaques échouent et les fonds restent intacts.

En une phrase, les corrections des trois dernières failles : nonce, échéance et domaine EIP-712 pour la trésorerie (OpenZeppelin) ; engagement puis révélation pour le quiz ; remboursements « pull » pour l'enchère.

### 7:00 – 7:30 · Relancer toute la suite de tests (30 s)

Terminal 2 :

```bash
npx hardhat test
```

À montrer : **47 passing**. Puis ouvrir `gas-report.txt`.

À dire :

> La correction a un coût : `retirer()` passe de 30 299 à 46 152 gaz à cause du verrou. Avec 10 gwei de frais de base et 2 gwei de pourboire, cela fait environ 0,00019 ETH de plus par retrait, contre 5 ETH volés sans la correction. Pour `tx.origin`, la version corrigée est même moins chère à chaque transfert, grâce au propriétaire `immutable`.

### 7:30 – 8:30 · Audit on-chain avec EtherShieldAuditor (1 min)

Terminal 2 :

```bash
npx hardhat run scripts/audit-onchain.js --network localhost
```

À montrer : la transaction `runFullAudit()` qui apparaît dans le terminal 1, puis le rapport affiché dans le terminal 2 : six blocs `[Faille n]`, chacun avec « attaque REUSSIE -> faille confirmee » et « attaque BLOQUEE -> correction validee », la synthèse **6 / 6 / 6** et la ligne de gaz (environ 10,6 millions, 17,7 % de la limite de bloc).

À dire :

> Cette fois, ce n'est plus JavaScript qui attaque : c'est un contrat. L'auditeur déploie chaque contrat vulnérable, rejoue l'attaque, déploie la version corrigée, rejoue la même attaque dans un try/catch, et enregistre le constat sur la blockchain. Trois points ont demandé de l'attention : pour `tx.origin`, les portefeuilles appartiennent au compte qui lance l'audit ; pour le rejeu, les signatures sont faites hors chaîne, car un contrat ne sait pas signer ; et pour le front-running, tout tient dans une transaction, donc l'ordre est simulé : la vraie démonstration avec la mempool, c'est le test 05. Limite à retenir : l'auditeur rejoue des attaques connues, il ne découvre pas de nouvelles failles.

### 8:30 – 9:30 · Résultats dans GitHub Actions (1 min)

Dans le navigateur : onglet **Actions** → dernière exécution de **Pipeline**.

À montrer :

1. Les deux jobs verts : « Compilation et tests » et « Audit Slither ».
2. Dans le job « Compilation et tests », l'étape « Audit on-chain (EtherShieldAuditor) », et son rapport dans le résumé de l'exécution : le même texte qu'en local, régénéré à chaque push.
3. Dans le résumé de l'exécution, la section « Audit Slither ».
4. L'alerte de réentrance sur `BanqueVulnerable.retirer()` et l'alerte `tx-origin` sur `PortefeuilleVulnerable.transferer()`.
5. Les artefacts `rapport-gaz` et `rapport-slither` en bas de la page.

À dire :

> Slither retrouve automatiquement la réentrance et `tx.origin`. En revanche, il ne peut pas savoir que `changerProprietaire()` aurait dû être réservée au propriétaire : c'est une erreur de logique métier. C'est pour ça que les tests d'attaque et l'analyse statique sont complémentaires.

Adapter ce passage aux résultats réels, notés dans la section 10 de `docs/rapport.md`.

### 9:30 – 10:00 · Conclusion (30 s)

À dire :

> Six failles, six corrections, chacune prouvée par des tests et rejouée on-chain par l'auditeur. Le pipeline rejoue les tests, l'audit on-chain et l'audit Slither à chaque push. À retenir : mettre à jour l'état avant les appels externes, protéger toutes les fonctions sensibles, authentifier avec `msg.sender` et jamais `tx.origin`, lier chaque signature à un nonce, une échéance et un contrat, ne rien supposer de secret dans une transaction en attente, et laisser chacun retirer ses propres fonds.

Arrêter le nœud dans le terminal 1 avec `Ctrl+C`.

## En cas de problème

| Problème | Solution |
|---|---|
| Le nœud ne démarre pas (port 8545 occupé) | Fermer l'autre nœud, ou lancer les tests sans `--network localhost` : ils tournent alors sur un réseau en mémoire, avec le même résultat. |
| Pas d'accès internet | Ouvrir le fichier `slither-report.md` téléchargé la veille. |
| Le rapport de gaz est incomplet | Les tests lancés avec `--network localhost` et `--grep` réécrivent `gas-report.txt` partiellement. Relancer `npx hardhat test` sans option. |
| L'audit on-chain échoue avec `Delai de revelation non ecoule` ou `Portefeuilles non detenus par tx.origin` | Problème de mise en place, pas de faille : relancer le script tel quel (il prépare tout lui-même), sans changer de compte. Sinon, le lancer sans `--network localhost`. |
| Manque de temps | Sauter l'étape 7:00 – 7:30 et citer les chiffres du gaz de mémoire. |
