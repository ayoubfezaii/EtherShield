# EtherShield — Rapport de sécurité

Module Blockchain, TEK-UP, ING-4-SSIR

## 1. Objet du rapport

Ce rapport présente trois vulnérabilités classiques des smart contracts Ethereum, reproduites dans un laboratoire local. Pour chacune, il décrit la faille, sa sévérité, son impact, sa cause racine, la preuve apportée par les tests, la correction appliquée, le résultat de la validation et les limites qui subsistent après correction. Une section est réservée aux résultats de l'audit statique Slither.

Tout le laboratoire s'exécute sur le réseau local Hardhat, avec des comptes de test et des fonds fictifs. Aucun fonds réel ni réseau public n'est impliqué.

## 2. Périmètre et méthode

| Élément | Contenu |
|---|---|
| Contrats vulnérables | `contracts/vulnerable/` : `BanqueVulnerable`, `CoffreVulnerable`, `PortefeuilleVulnerable` |
| Contrats corrigés | `contracts/fixed/` : `BanqueSecurisee`, `CoffreSecurise`, `PortefeuilleSecurise` |
| Contrats d'attaque | `contracts/attackers/` : `AttaquantReentrance`, `AttaquantPhishing` |
| Tests | `test/01-reentrance.test.js`, `test/02-controle-acces.test.js`, `test/03-tx-origin.test.js` |
| Outils | Hardhat 2, Solidity 0.8.24, ethers v6, Mocha/Chai, hardhat-gas-reporter, Slither |
| Intégration continue | GitHub Actions, `.github/workflows/pipeline.yml` |

Démarche suivie pour chaque vulnérabilité :

1. écrire un contrat contenant la faille ;
2. écrire un test qui exploite la faille et vérifie que l'attaque réussit (test `FAILLE`) ;
3. écrire le contrat corrigé ;
4. rejouer exactement la même attaque et vérifier qu'elle échoue (test `CORRECTION`) ;
5. vérifier que l'usage légitime fonctionne dans les deux versions ;
6. confronter le résultat à l'analyse statique de Slither (section 7).

## 3. Synthèse

| # | Vulnérabilité | Référence | Sévérité | Impact démontré | Correction | Validation |
|---|---|---|---|---|---|---|
| 1 | Réentrance | SWC-107 | Critique | 5 ETH des clients volés avec 1 ETH de mise | Patron Checks-Effects-Interactions et verrou anti-réentrance | 4/4 tests réussis |
| 2 | Contrôle d'accès manquant | SWC-105 / SWC-106 | Critique | Prise de contrôle du coffre et vol de ses 10 ETH | Modificateur `seulProprietaire` sur chaque fonction sensible | 5/5 tests réussis |
| 3 | Authentification par `tx.origin` | SWC-115 | Élevée | 10 ETH du portefeuille volés par hameçonnage | Authentification par `msg.sender` | 6/6 tests réussis |

Échelle de sévérité utilisée :

- **Critique** : perte totale des fonds, exploitable par n'importe qui, sans condition préalable.
- **Élevée** : perte totale des fonds, mais l'attaque exige une action de la victime.
- **Moyenne** : perte partielle ou blocage temporaire des fonds, ou attaque sous conditions fortes.
- **Faible** : écart aux bonnes pratiques sans impact direct démontré.

## 4. Vulnérabilité n°1 : réentrance

Fichiers : `contracts/vulnerable/BanqueVulnerable.sol`, `contracts/fixed/BanqueSecurisee.sol`, `contracts/attackers/AttaquantReentrance.sol`, `test/01-reentrance.test.js`.

### 4.1 Description

`BanqueVulnerable` est une banque minimale : chaque client dépose des ethers avec `deposer()` et les récupère avec `retirer()`.

Quand un contrat envoie des ethers avec `call` à une adresse qui est elle-même un contrat, la fonction `receive()` du destinataire s'exécute. Pendant ce temps, la banque est « en pause » au milieu de `retirer()`. Le destinataire peut en profiter pour rappeler `retirer()` avant que la première exécution soit terminée : c'est la réentrance.

```solidity
function retirer() external {
    uint256 montant = soldes[msg.sender];
    require(montant > 0, "Solde nul");                  // 1. vérification

    (bool ok, ) = msg.sender.call{value: montant}("");  // 2. interaction
    require(ok, "Echec envoi");

    soldes[msg.sender] = 0;                             // 3. effet : trop tard
}
```

Scénario d'attaque :

1. Alice et Bob déposent 3 ETH et 2 ETH dans la banque.
2. L'attaquant déploie `AttaquantReentrance` et appelle `attaquer()` avec 1 ETH.
3. Le contrat d'attaque dépose 1 ETH, puis appelle `retirer()`.
4. La banque lui envoie 1 ETH, ce qui déclenche son `receive()`.
5. `receive()` rappelle `retirer()`. Le solde enregistré vaut toujours 1 ETH : la banque paie de nouveau.
6. La boucle continue tant que la banque possède au moins 1 ETH.

### 4.2 Sévérité : critique

- **Exploitabilité** : n'importe qui peut lancer l'attaque, en une seule transaction, sans privilège particulier. Il suffit d'être client de la banque.
- **Précédent réel** : l'attaque de The DAO (2016), environ 3,6 millions d'ETH détournés, qui a conduit à la scission entre Ethereum et Ethereum Classic.

### 4.3 Impact

- Perte de la totalité des ethers détenus par la banque, quel que soit leur propriétaire.
- La comptabilité interne devient fausse : les soldes d'Alice et Bob sont toujours affichés (3 ETH et 2 ETH), mais il n'y a plus d'ethers pour les honorer. Leurs retraits échouent.
- L'attaque tient en une transaction : aucune surveillance humaine n'a le temps de réagir.

### 4.4 Cause racine

L'ordre des opérations dans `retirer()` : l'appel externe (envoi des ethers) a lieu **avant** la mise à jour de l'état (remise à zéro du solde). Pendant l'appel externe, le contrat est dans un état incohérent : l'argent est parti, mais le solde dit encore qu'il est dû. Deux facteurs aggravent le problème :

- `call` transmet tout le gaz restant au destinataire, qui peut donc exécuter du code arbitraire ;
- aucun mécanisme n'empêche de rentrer une seconde fois dans la fonction.

### 4.5 Preuve

Test : `1 - Reentrance > BanqueVulnerable > FAILLE : l'attaquant vide la banque avec une mise de 1 ETH`.

Ce que le test vérifie après l'attaque :

- le solde de la banque passe de 5 ETH (avant l'attaque) à 0 ;
- le contrat d'attaque détient 6 ETH, soit sa mise de 1 ETH plus les 5 ETH des clients ;
- `retirer()` a été rappelée 5 fois (compteur `nombreReentrees`) ;
- les soldes internes d'Alice (3 ETH) et Bob (2 ETH) sont inchangés, mais le retrait d'Alice échoue avec `Echec envoi` ;
- l'attaquant rapatrie les 6 ETH sur son compte avec `recupererButin()`.

### 4.6 Correction

`BanqueSecurisee` combine deux protections.

**Le patron Checks-Effects-Interactions (CEI).** L'état est mis à jour avant l'appel externe :

```solidity
function retirer() external nonReentrant {
    uint256 montant = soldes[msg.sender];
    require(montant > 0, "Solde nul");                  // 1. vérification

    soldes[msg.sender] = 0;                             // 2. effet

    (bool ok, ) = msg.sender.call{value: montant}("");  // 3. interaction
    require(ok, "Echec envoi");
}
```

Si le destinataire rappelle `retirer()`, son solde vaut déjà zéro.

**Un verrou anti-réentrance.** Le modificateur `nonReentrant` refuse tout nouvel appel tant que le précédent n'est pas terminé :

```solidity
modifier nonReentrant() {
    require(!verrouille, "Reentrance detectee");
    verrouille = true;
    _;
    verrouille = false;
}
```

Le CEI suffit à corriger cette fonction. Le verrou est une défense en profondeur : il protège aussi contre un oubli lors d'une évolution future du contrat.

### 4.7 Résultat de validation

| Test | Résultat |
|---|---|
| `BanqueVulnerable > fonctionne normalement pour un client honnete` | Réussi : Alice retire exactement ses 3 ETH. |
| `BanqueVulnerable > FAILLE : l'attaquant vide la banque avec une mise de 1 ETH` | Réussi : l'attaque fonctionne, la faille est démontrée. |
| `BanqueSecurisee > fonctionne normalement pour un client honnete` | Réussi : la correction ne casse pas l'usage légitime. |
| `BanqueSecurisee > CORRECTION : la meme attaque echoue et les fonds restent intacts` | Réussi : la transaction d'attaque est entièrement annulée (`Echec envoi`), la banque conserve 5 ETH, le contrat d'attaque n'a rien gagné, Alice et Bob retirent normalement. |

Conclusion : la faille est démontrée sur la version vulnérable et corrigée sur la version sécurisée.

### 4.8 Limites résiduelles

- **Verrou limité aux fonctions marquées.** Le verrou ne protège que les fonctions qui portent `nonReentrant`. Si une nouvelle fonction qui modifie `soldes` est ajoutée sans ce modificateur, une réentrance « inter-fonctions » redevient possible.
- **Réentrance en lecture seule.** Pendant un retrait, `soldeTotal()` peut être lue par un autre contrat. Ici, avec le CEI, l'état est déjà cohérent au moment de l'appel externe, mais un contrat tiers qui se fierait à cette valeur doit rester prudent.
- **Destinataire qui refuse les ethers.** Si un client est un contrat dont `receive()` échoue toujours, son propre retrait échoue toujours. Ses fonds restent bloqués, sans effet sur les autres clients. Un modèle « pull payment » plus élaboré permettrait de retirer vers une autre adresse.
- **Code non audité.** Le verrou est écrit à la main à des fins pédagogiques. En production, on utilise le `ReentrancyGuard` d'OpenZeppelin, audité et moins coûteux en gaz.
- **Couverture des tests.** Les tests rejouent un seul scénario d'attaque (réentrance sur la même fonction). Ils ne prouvent pas l'absence de toute autre forme de réentrance.
- **Coût.** Le verrou augmente le coût de `retirer()` d'environ 16 000 gaz (section 9).

## 5. Vulnérabilité n°2 : contrôle d'accès manquant

Fichiers : `contracts/vulnerable/CoffreVulnerable.sol`, `contracts/fixed/CoffreSecurise.sol`, `test/02-controle-acces.test.js`.

### 5.1 Description

`CoffreVulnerable` est un coffre que tout le monde peut alimenter, mais que seul son propriétaire est censé pouvoir vider. La fonction `retirerTout()` vérifie bien l'appelant. En revanche, la fonction qui change le propriétaire a été laissée sans aucune vérification :

```solidity
function changerProprietaire(address nouveau) external {
    proprietaire = nouveau;   // aucune vérification de l'appelant
}
```

Scénario d'attaque :

1. Le propriétaire déploie le coffre et y dépose 10 ETH.
2. L'attaquant appelle `changerProprietaire(sonAdresse)`.
3. L'attaquant, désormais propriétaire, appelle `retirerTout()` et reçoit les 10 ETH.

Aucun contrat d'attaque n'est nécessaire : deux transactions depuis un compte ordinaire suffisent.

### 5.2 Sévérité : critique

- **Exploitabilité** : triviale. Aucune compétence technique particulière, aucune condition préalable, aucun contrat à écrire.
- **Précédents réels** : les deux incidents du portefeuille multi-signatures Parity (2017), dus à une fonction d'initialisation restée accessible à tous. Le premier a permis le vol d'environ 150 000 ETH, le second a gelé environ 513 000 ETH. Les défauts de contrôle d'accès figurent en tête du classement OWASP Smart Contract Top 10.

### 5.3 Impact

- Perte de la totalité des fonds du coffre.
- Perte définitive du contrôle du contrat par son propriétaire légitime : il ne peut ni récupérer la propriété, ni retirer les fonds déposés ensuite.
- Tout dépôt futur dans le coffre profite à l'attaquant.

### 5.4 Cause racine

En Solidity, une fonction `public` ou `external` est appelable par **n'importe quelle adresse** tant qu'on ne la restreint pas explicitement. Le développeur a protégé la fonction de retrait, mais pas la fonction qui décide **qui** a le droit de retirer. Le contrôle d'accès a été pensé fonction par fonction au lieu d'être appliqué à toutes les fonctions sensibles. Une protection est aussi faible que la fonction la moins protégée qui permet de la contourner.

### 5.5 Preuve

Test : `2 - Controle d'acces manquant > CoffreVulnerable > FAILLE : n'importe qui peut se nommer proprietaire puis vider le coffre`.

Ce que le test vérifie :

- un retrait direct par l'attaquant est bien refusé (`Pas le proprietaire`) ;
- l'attaquant appelle `changerProprietaire()` et devient propriétaire ;
- il retire les 10 ETH : le coffre perd 10 ETH, l'attaquant en gagne 10 ;
- le propriétaire d'origine est désormais refusé par `retirerTout()`.

### 5.6 Correction

`CoffreSecurise` centralise la règle d'accès dans un modificateur, appliqué à toutes les fonctions d'administration :

```solidity
modifier seulProprietaire() {
    require(msg.sender == proprietaire, "Pas le proprietaire");
    _;
}

function changerProprietaire(address nouveau) external seulProprietaire {
    require(nouveau != address(0), "Adresse zero interdite");
    proprietaire = nouveau;
}

function retirerTout() external seulProprietaire { ... }
```

Le refus de l'adresse zéro évite une erreur de manipulation qui bloquerait les fonds pour toujours. La fonction `deposer()` reste volontairement ouverte à tous.

Après l'audit Slither, `retirerTout()` émet son événement `RetraitTotal` **avant** l'envoi des ethers, et non plus après (section 7.5).

### 5.7 Résultat de validation

| Test | Résultat |
|---|---|
| `CoffreVulnerable > FAILLE : n'importe qui peut se nommer proprietaire puis vider le coffre` | Réussi : l'attaque fonctionne, la faille est démontrée. |
| `CoffreSecurise > CORRECTION : un inconnu ne peut pas changer le proprietaire` | Réussi : appel rejeté, propriétaire inchangé. |
| `CoffreSecurise > CORRECTION : un inconnu ne peut pas vider le coffre` | Réussi : appel rejeté, les 10 ETH restent dans le coffre. |
| `CoffreSecurise > le proprietaire legitime peut retirer et transmettre la propriete` | Réussi : l'événement `ProprietaireChange` est émis, l'ancien propriétaire perd ses droits, le nouveau retire les 10 ETH. |
| `CoffreSecurise > refuse l'adresse zero comme nouveau proprietaire` | Réussi : appel rejeté avec `Adresse zero interdite`. |

Conclusion : la faille est démontrée sur la version vulnérable et corrigée sur la version sécurisée, sans perte de fonctionnalité pour le propriétaire.

### 5.8 Limites résiduelles

- **Point unique de défaillance.** Toute la sécurité repose sur la clé privée d'un seul compte. Si elle est volée, l'attaquant obtient tous les droits. Un portefeuille multi-signatures ou un `AccessControl` à plusieurs rôles réduirait ce risque.
- **Transfert de propriété en une étape.** Si le propriétaire se trompe d'adresse (adresse valide mais non contrôlée), le contrôle est perdu définitivement. Seule l'adresse zéro est filtrée. Le modèle `Ownable2Step` d'OpenZeppelin (le nouveau propriétaire doit accepter) élimine ce risque.
- **Pas de délai.** Un propriétaire compromis peut vider le coffre immédiatement. Un délai (timelock) laisserait le temps de réagir.
- **Détection par les outils.** Un contrôle d'accès manquant est une erreur de logique métier : un outil ne peut pas deviner qu'une fonction aurait dû être réservée. Les tests et la revue de code restent indispensables (section 7).
- **Code non audité.** En production, on utilise `Ownable`, `Ownable2Step` ou `AccessControl` d'OpenZeppelin.

## 6. Vulnérabilité n°3 : authentification par `tx.origin`

Fichiers : `contracts/vulnerable/PortefeuilleVulnerable.sol`, `contracts/fixed/PortefeuilleSecurise.sol`, `contracts/attackers/AttaquantPhishing.sol`, `test/03-tx-origin.test.js`.

### 6.1 Description

`PortefeuilleVulnerable` est un portefeuille dont seul le propriétaire peut transférer les fonds. Il authentifie son propriétaire avec `tx.origin` :

```solidity
function transferer(address payable destinataire, uint256 montant) external {
    require(tx.origin == proprietaire, "Pas le proprietaire");
    ...
}
```

Solidity expose deux variables qui identifient « qui appelle » :

| Variable | Signification |
|---|---|
| `msg.sender` | L'appelant direct de la fonction (un compte ou un contrat). |
| `tx.origin` | Le compte qui a signé la transaction, au tout début de la chaîne d'appels. |

Lors d'un appel direct, les deux sont identiques. Elles diffèrent dès qu'un contrat intermédiaire s'intercale :

```text
Propriétaire ──signe──> Contrat piège ──appelle──> Portefeuille

vu depuis le Portefeuille :
  tx.origin  = Propriétaire
  msg.sender = Contrat piège
```

Scénario d'attaque :

1. Le propriétaire détient 10 ETH dans son portefeuille.
2. L'attaquant déploie `AttaquantPhishing`, qui expose une fonction d'apparence anodine, `reclamerRecompense()`.
3. Par hameçonnage (faux site, faux airdrop), il amène le propriétaire à appeler cette fonction.
4. Le contrat piège appelle `transferer(attaquant, totalité du solde)` sur le portefeuille.
5. Le portefeuille vérifie `tx.origin` : c'est bien le propriétaire. Les 10 ETH partent chez l'attaquant.

### 6.2 Sévérité : élevée

- **Exploitabilité** : l'attaque exige que la victime signe une transaction vers le contrat piège. Cette condition la rend moins directe que les deux précédentes, d'où une sévérité élevée plutôt que critique. L'hameçonnage reste toutefois l'un des vecteurs d'attaque les plus courants de l'écosystème.
- **Caractère trompeur** : en appel direct, la vérification par `tx.origin` semble fonctionner (un attaquant qui appelle lui-même `transferer()` est refusé). Un test superficiel ne révèle donc pas la faille.

### 6.3 Impact

- Perte de la totalité des fonds du portefeuille en une seule transaction.
- La victime a elle-même signé la transaction : du point de vue de la blockchain, l'opération est « légitime » et ne peut pas être annulée.
- N'importe quel contrat avec lequel le propriétaire interagit (jeu, place de marché, airdrop) peut agir en son nom.

### 6.4 Cause racine

Confusion entre **l'origine de la transaction** et **l'appelant direct**. `tx.origin` répond à la question « qui a signé la transaction ? », alors que l'autorisation doit répondre à « qui me demande d'exécuter cette action ? ». En utilisant `tx.origin`, le portefeuille délègue implicitement ses droits à tous les contrats que son propriétaire appelle.

### 6.5 Preuve

Test : `3 - Authentification par tx.origin > PortefeuilleVulnerable > FAILLE : le portefeuille est vide si le proprietaire appelle le contrat piege`.

Ce que le test vérifie :

- le propriétaire appelle lui-même `reclamerRecompense()` sur le contrat piège ;
- le portefeuille perd 10 ETH et l'attaquant en gagne 10 ;
- le solde final du portefeuille est 0.

Le test `refuse un appel direct de l'attaquant` montre en complément que la faille est invisible en appel direct.

### 6.6 Correction

`PortefeuilleSecurise` remplace `tx.origin` par `msg.sender` :

```solidity
require(msg.sender == proprietaire, "Pas le proprietaire");
```

Dans le scénario d'attaque, `msg.sender` vaut l'adresse du contrat piège : l'appel est rejeté. Règle générale : ne jamais utiliser `tx.origin` pour une décision d'autorisation.

Après l'audit Slither, trois durcissements ont été ajoutés (section 7.5) :

```solidity
address public immutable proprietaire;   // fixé au déploiement, non modifiable

function transferer(address payable destinataire, uint256 montant) external {
    require(msg.sender == proprietaire, "Pas le proprietaire");
    require(destinataire != address(0), "Adresse zero interdite");  // ethers non perdus
    emit Transfert(destinataire, montant);                         // événement avant l'envoi
    (bool ok, ) = destinataire.call{value: montant}("");
    require(ok, "Echec envoi");
}
```

### 6.7 Résultat de validation

| Test | Résultat |
|---|---|
| `PortefeuilleVulnerable > fonctionne normalement quand le proprietaire appelle directement` | Réussi : transfert de 1 ETH vers un ami. |
| `PortefeuilleVulnerable > refuse un appel direct de l'attaquant` | Réussi : la protection semble fonctionner en appel direct. |
| `PortefeuilleVulnerable > FAILLE : le portefeuille est vide si le proprietaire appelle le contrat piege` | Réussi : l'attaque fonctionne, la faille est démontrée. |
| `PortefeuilleSecurise > fonctionne normalement quand le proprietaire appelle directement` | Réussi : la correction ne casse pas l'usage légitime. |
| `PortefeuilleSecurise > CORRECTION : le meme hameconnage echoue et les fonds restent intacts` | Réussi : appel rejeté avec `Pas le proprietaire`, les 10 ETH restent dans le portefeuille. |
| `PortefeuilleSecurise > refuse l'adresse zero comme destinataire` | Réussi : appel rejeté avec `Adresse zero interdite`, les 10 ETH restent dans le portefeuille. |

Conclusion : la faille est démontrée sur la version vulnérable et corrigée sur la version sécurisée. Grâce au propriétaire `immutable`, un transfert coûte même moins de gaz qu'avant la correction (section 9).

### 6.8 Limites résiduelles

- **L'hameçonnage reste possible sous une autre forme.** La correction empêche un contrat intermédiaire d'agir au nom du propriétaire. Elle n'empêche pas un attaquant de convaincre le propriétaire de signer directement un appel `transferer(adresseAttaquant, montant)` sur son propre portefeuille. Ce risque relève de la vigilance de l'utilisateur et de l'interface (affichage clair des transactions avant signature).
- **Point unique de défaillance.** Comme pour le coffre, la sécurité repose sur la clé d'un seul compte.
- **`tx.origin` dans d'autres usages.** Certains contrats utilisent `tx.origin == msg.sender` pour vérifier que l'appelant est un compte humain et non un contrat. Depuis l'EIP-7702 (mise à jour Pectra), un compte peut porter du code : cette vérification n'est plus fiable et ne doit pas servir de mécanisme de sécurité.

## 7. Audit Slither

### 7.1 Méthode

[Slither](https://github.com/crytic/slither) est un outil d'analyse statique pour Solidity, développé par Trail of Bits. Il examine le code source sans l'exécuter et signale les motifs dangereux connus (« détecteurs »).

Slither est lancé automatiquement à chaque push par le pipeline GitHub Actions (`.github/workflows/pipeline.yml`, job « Audit Slither »), avec l'action officielle `crytic/slither-action`. Il analyse tous les contrats du dossier `contracts/`.

Le pipeline est configuré avec `fail-on: none` : il ne doit pas échouer à cause des failles, puisque les contrats de `contracts/vulnerable/` sont volontairement vulnérables. Le but est de documenter ce que l'outil détecte.

Pour récupérer les résultats :

1. ouvrir l'onglet **Actions** du dépôt GitHub ;
2. ouvrir la dernière exécution du workflow **Pipeline** ;
3. lire le rapport dans le résumé de l'exécution (section « Audit Slither »), ou télécharger l'artefact **rapport-slither** (fichier `slither-report.md`).

### 7.2 Résultats attendus

Le tableau ci-dessous indique ce que l'on s'attend à voir, d'après les détecteurs documentés de Slither. Il doit être confronté aux résultats réels (section 7.3).

| Contrat | Fonction | Détecteur attendu | Lien avec le laboratoire |
|---|---|---|---|
| `BanqueVulnerable` | `retirer()` | `reentrancy-eth` (sévérité haute) | Faille n°1 : écriture d'état après un envoi d'ethers. |
| `PortefeuilleVulnerable` | `transferer()` | `tx-origin` (sévérité moyenne) | Faille n°3 : autorisation par `tx.origin`. |
| `CoffreVulnerable` | `changerProprietaire()` | `missing-zero-check` (sévérité faible) | Signale seulement l'absence de vérification de l'adresse zéro, pas le contrôle d'accès manquant. |
| `BanqueSecurisee`, `CoffreSecurise` | `retirer()`, `retirerTout()` | possiblement `reentrancy-events` (sévérité faible) | Événement émis après l'envoi d'ethers. Sans danger ici grâce au CEI et au verrou : faux positif probable. |
| Tous | fonctions utilisant `call` | `low-level-calls` (informatif) | Usage volontaire de `call` pour envoyer des ethers. |
| `AttaquantReentrance` | `receive()`, `attaquer()` | détecteurs de réentrance | Contrat d'attaque : comportement voulu. |

Point important : Slither n'a pas de détecteur capable de dire qu'une fonction « aurait dû » être réservée au propriétaire. La faille n°2 risque donc de ne pas être signalée en tant que telle. C'est une limite connue de l'analyse statique face aux erreurs de logique métier.

### 7.3 Résultats obtenus

Date de l'exécution : _à compléter_
Lien vers l'exécution GitHub Actions : _à compléter_
Version de Slither : _à compléter_

Résumé des résultats :

| Contrat | Fonction | Détecteur | Sévérité Slither | Vrai positif / faux positif | Faille du laboratoire |
|---|---|---|---|---|---|
| _à compléter_ | | | | | |

Sortie brute de Slither (coller ici le contenu de `slither-report.md`) :

```text
À compléter
```

### 7.4 Analyse

_À compléter après lecture des résultats. Questions à traiter :_

- _Slither détecte-t-il la réentrance de `BanqueVulnerable` ? et l'usage de `tx.origin` dans `PortefeuilleVulnerable` ?_
- _Le contrôle d'accès manquant de `CoffreVulnerable` est-il signalé ? Sinon, pourquoi ?_
- _Les contrats corrigés font-ils encore l'objet d'alertes ? Sont-elles de vrais problèmes ou des faux positifs ?_
- _Qu'apportent les tests que Slither n'apporte pas, et inversement ?_

### 7.5 Durcissements appliqués après l'audit

À la suite du rapport Slither, les contrats corrigés ont été durcis. Les contrats vulnérables et les contrats d'attaque n'ont pas été modifiés : ils doivent rester vulnérables pour la démonstration.

| Alerte Slither | Contrat | Modification | Raison |
|---|---|---|---|
| `missing-zero-check` (ID-6) | `PortefeuilleSecurise.transferer()` | Refus de l'adresse zéro comme destinataire (`Adresse zero interdite`) | Des ethers envoyés à l'adresse zéro sont perdus pour toujours. |
| `reentrancy-events` (ID-9, ID-11) | `PortefeuilleSecurise.transferer()`, `CoffreSecurise.retirerTout()` | Événement émis avant l'envoi des ethers | Respect strict de l'ordre Checks-Effects-Interactions : aucun code (même un événement) après l'appel externe. Si l'envoi échoue, la transaction entière est annulée, événement compris. |
| `immutable-states` (ID-24) | `PortefeuilleSecurise.proprietaire` | Variable déclarée `immutable` | Le propriétaire n'est jamais modifié après le déploiement. `immutable` garantit qu'il ne pourra pas l'être et rend sa lecture moins chère. |

Validation : nouveau test `PortefeuilleSecurise > refuse l'adresse zero comme destinataire`, et l'ensemble des tests existants réussit toujours (15/15).

Les numéros d'alerte (ID) sont ceux du rapport Slither d'origine ; ils changent d'une exécution à l'autre. Pour vérifier que ces alertes ont disparu, relancer le pipeline et comparer le nouveau rapport avec l'ancien.

## 8. Exécution

### 8.1 Tests

Prérequis : Node.js 20 ou plus récent.

```bash
npm install
npx hardhat test
```

Pour ne lancer qu'une vulnérabilité :

```bash
npx hardhat test test/01-reentrance.test.js
npx hardhat test test/02-controle-acces.test.js
npx hardhat test test/03-tx-origin.test.js
```

Résultat obtenu : 15 tests réussis sur 15.

| Fichier de test | Tests |
|---|---|
| `01-reentrance.test.js` | 4 |
| `02-controle-acces.test.js` | 5 |
| `03-tx-origin.test.js` | 6 |

Convention de nommage : un test `FAILLE` réussit quand l'attaque fonctionne sur le contrat vulnérable, un test `CORRECTION` réussit quand la même attaque échoue sur le contrat corrigé.

### 8.2 Déploiement sur un nœud local

```bash
# Terminal 1 : démarrer le nœud local (20 comptes de test avec 10 000 ETH fictifs chacun)
npx hardhat node

# Terminal 2 : déployer les 6 contrats (3 vulnérables, 3 corrigés)
npx hardhat run scripts/deploy.js --network localhost
```

Le script refuse de s'exécuter sur un autre réseau que le réseau Hardhat local (chainId 31337).

### 8.3 Intégration continue

À chaque push, le pipeline GitHub Actions installe les dépendances, compile les contrats, lance les tests avec le rapport de gaz, puis lance Slither. Le rapport de gaz (`rapport-gaz`) et le rapport Slither (`rapport-slither`) sont disponibles en artefacts de chaque exécution.

## 9. Analyse du gaz

### 9.1 Méthode

Le plugin `hardhat-gas-reporter` (inclus dans `hardhat-toolbox`) est activé dans `hardhat.config.js`. À chaque exécution de `npx hardhat test`, il mesure le gaz consommé par chaque fonction appelée et par chaque déploiement, puis écrit le résultat dans `gas-report.txt` à la racine du projet.

Conditions de mesure : Solidity 0.8.24, optimiseur désactivé, réseau local Hardhat. Les valeurs ci-dessous sont copiées du rapport généré. Seules les transactions réussies sont mesurées : les appels rejetés (attaques bloquées) n'apparaissent pas.

### 9.2 Tableau comparatif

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

Ces valeurs tiennent compte des durcissements appliqués après l'audit Slither (section 7.5). Ils n'ont changé le gaz que du portefeuille : déplacer l'événement de `CoffreSecurise.retirerTout()` avant l'envoi ne change pas son coût.

À titre d'information, le rapport mesure aussi les contrats d'attaque :

| Contrat d'attaque | Opération | Gaz |
|---|---|---:|
| `AttaquantReentrance` | Déploiement | 546 965 |
| | `attaquer()` (contre la banque vulnérable) | 140 064 |
| | `recupererButin()` | 28 400 |
| `AttaquantPhishing` | Déploiement | 224 862 |
| | `reclamerRecompense()` (contre le portefeuille vulnérable) | 38 442 |

### 9.3 Interprétation

**Réentrance : la correction coûte plus cher.**

- `retirer()` passe de 30 299 à 46 152 gaz. Le surcoût vient du verrou anti-réentrance : la fonction écrit deux fois dans le stockage du contrat (verrou fermé au début, rouvert à la fin). L'écriture dans le stockage est l'opération la plus chère de l'EVM. Ethereum rembourse une partie de ce coût quand la variable revient à zéro, mais ce remboursement est plafonné à 20 % du gaz de la transaction, donc il ne compense pas tout.
- Le changement d'ordre des instructions (patron CEI) ne coûte rien : ce sont les mêmes opérations, exécutées dans un autre ordre.
- `deposer()` est identique dans les deux versions, son coût ne change pas.
- Le déploiement coûte 12,4 % de plus, car le contrat contient davantage de code (le verrou et son message d'erreur). Le déploiement est facturé en fonction de la taille du code.

Le surcoût est justifié : environ 16 000 gaz par retrait, contre la perte de la totalité des fonds de la banque. Si l'on voulait réduire ce coût, le CEI seul suffirait à corriger cette fonction, et le `ReentrancyGuard` d'OpenZeppelin est un verrou optimisé, moins cher que celui écrit ici à des fins pédagogiques.

**Contrôle d'accès : la correction coûte presque la même chose.**

- `changerProprietaire()` coûte 190 gaz de plus (+0,7 %). C'est le prix de deux vérifications supplémentaires : l'appelant est-il le propriétaire, et la nouvelle adresse est-elle différente de zéro. Une comparaison en mémoire coûte très peu.
- `retirerTout()` et `deposer()` ne changent pas : la version vulnérable faisait déjà la même vérification dans `retirerTout()`, le modificateur ne fait que la réécrire autrement.
- Le déploiement coûte 17,3 % de plus, pour la même raison que la banque : plus de code (le modificateur est recopié dans chaque fonction protégée, plus un nouveau message d'erreur).

Le surcoût est justifié sans hésitation : 190 gaz par appel et un déploiement un peu plus cher, payé une seule fois, contre la perte du contrat et de ses fonds.

**`tx.origin` : la correction rend les transferts moins chers.**

- Remplacer `tx.origin` par `msg.sender` ne coûte rien : les deux se lisent au même prix (2 gaz chacun).
- `transferer()` coûte 2 098 gaz de moins (−5,9 %). Le propriétaire étant `immutable`, sa valeur est inscrite directement dans le code du contrat : plus besoin de la lire dans le stockage, une lecture qui coûte 2 100 gaz. Cette économie dépasse largement le coût de la nouvelle vérification de l'adresse zéro.
- Le déploiement coûte 7,0 % de plus, car le contrat contient plus de code (la vérification de l'adresse zéro et son message d'erreur). Ce surcoût est payé une seule fois.

C'est le cas le plus net : la version corrigée est plus sûre et moins chère à chaque utilisation. Il n'y a aucune raison de conserver `tx.origin`.

### 9.4 Exemple de conversion du gaz en ETH

Formule du cours :

```text
frais = gaz utilisé × (frais de base + pourboire)
```

Hypothèses : frais de base de 10 gwei, pourboire de 2 gwei. Rappel : 1 ETH = 1 000 000 000 gwei.

Un retrait sur la banque corrigée, `BanqueSecurisee.retirer()`, consomme 46 152 gaz :

```text
46 152 × (10 + 2) = 553 824 gwei = 0,000553824 ETH
```

Le même retrait sur la banque vulnérable consomme 30 299 gaz :

```text
30 299 × (10 + 2) = 363 588 gwei = 0,000363588 ETH
```

La protection contre la réentrance coûte donc 190 236 gwei de plus par retrait, soit 0,000190236 ETH. Dans le test d'attaque, la faille permet de voler 5 ETH en une seule transaction.

### 9.5 Limites

- Les mesures sont faites sans optimiseur. Avec l'optimiseur de Solidity activé, les valeurs absolues baisseraient, mais le sens des écarts resterait le même.
- La colonne « # calls » de `gas-report.txt` compte certaines transactions plusieurs fois avec cette version du plugin. Elle ne doit pas être utilisée ; les valeurs de gaz, elles, sont identiques d'un appel à l'autre (colonnes Min et Max vides).
- Les tests lancés contre un nœud local (`--network localhost`) réécrivent aussi `gas-report.txt`. Pour obtenir le rapport complet, relancer `npx hardhat test` sans option.

## 10. Recommandations générales

1. Appliquer systématiquement l'ordre Checks-Effects-Interactions dans toute fonction qui effectue un appel externe.
2. Protéger chaque fonction sensible par un contrôle d'accès explicite, et auditer la visibilité de toutes les fonctions.
3. Authentifier avec `msg.sender`, jamais avec `tx.origin`.
4. S'appuyer sur des bibliothèques auditées (OpenZeppelin : `ReentrancyGuard`, `Ownable2Step`, `AccessControl`) plutôt que de réécrire ces mécanismes.
5. Combiner plusieurs méthodes de vérification : tests d'attaque, analyse statique (Slither) et revue de code. Aucune ne suffit seule.
6. Automatiser ces vérifications dans un pipeline d'intégration continue, pour qu'elles soient rejouées à chaque modification.

## 11. Références

- SWC Registry : SWC-105, SWC-106, SWC-107, SWC-115 — https://swcregistry.io
- OWASP Smart Contract Top 10 — https://owasp.org/www-project-smart-contract-top-10/
- Documentation Solidity, « Security Considerations » — https://docs.soliditylang.org/en/latest/security-considerations.html
- Slither — https://github.com/crytic/slither
- Slither, liste des détecteurs — https://github.com/crytic/slither/wiki/Detector-Documentation
- OpenZeppelin Contracts — https://docs.openzeppelin.com/contracts
