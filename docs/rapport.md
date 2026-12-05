# EtherShield — Rapport de sécurité

Module Blockchain, TEK-UP, ING-4-SSIR

## 1. Objet du rapport

Ce rapport présente six vulnérabilités classiques des smart contracts Ethereum, reproduites dans un laboratoire local. Pour chacune, il décrit la faille, sa sévérité, son impact, sa cause racine, la preuve apportée par les tests, la correction appliquée, le résultat de la validation et les limites qui subsistent après correction. Une section est réservée aux résultats de l'audit statique Slither, une autre à l'auditeur on-chain qui rejoue toutes les attaques depuis un contrat.

Tout le laboratoire s'exécute sur le réseau local Hardhat, avec des comptes de test et des fonds fictifs. Aucun fonds réel ni réseau public n'est impliqué.

## 2. Périmètre et méthode

| Élément | Contenu |
|---|---|
| Contrats vulnérables | `contracts/vulnerable/` : `BanqueVulnerable`, `CoffreVulnerable`, `PortefeuilleVulnerable`, `TresorerieVulnerable`, `QuizVulnerable`, `EnchereVulnerable` |
| Contrats corrigés | `contracts/fixed/` : `BanqueSecurisee`, `CoffreSecurise`, `PortefeuilleSecurise`, `TresorerieSecurisee`, `QuizSecurise`, `EnchereSecurisee` |
| Contrats d'attaque | `contracts/attackers/` : `AttaquantReentrance`, `AttaquantPhishing`, `AttaquantBlocage` |
| Tests | `test/01-reentrance.test.js`, `test/02-controle-acces.test.js`, `test/03-tx-origin.test.js`, `test/04-rejeu-signature.test.js`, `test/05-front-running.test.js`, `test/06-deni-de-service.test.js`, `test/07-auditeur-onchain.test.js` |
| Outils | Hardhat 2, Solidity 0.8.24, ethers v6, Mocha/Chai, hardhat-gas-reporter, Slither, OpenZeppelin Contracts 5.4.0 |
| Auditeur on-chain | `contracts/audit/` : `EtherShieldAuditor`, six modules d'audit, `ActeurAudit` ; `scripts/audit-onchain.js` (section 11) |
| Intégration continue | GitHub Actions, `.github/workflows/pipeline.yml` |

Démarche suivie pour chaque vulnérabilité :

1. écrire un contrat contenant la faille ;
2. écrire un test qui exploite la faille et vérifie que l'attaque réussit (test `FAILLE`) ;
3. écrire le contrat corrigé ;
4. rejouer exactement la même attaque et vérifier qu'elle échoue (test `CORRECTION`) ;
5. vérifier que l'usage légitime fonctionne dans les deux versions ;
6. confronter le résultat à l'analyse statique de Slither (section 10) ;
7. rejouer toutes les attaques on-chain avec l'auditeur `EtherShieldAuditor` (section 11).

## 3. Synthèse

| # | Vulnérabilité | Référence | Sévérité | Impact démontré | Correction | Validation |
|---|---|---|---|---|---|---|
| 1 | Réentrance | SWC-107 | Critique | 5 ETH des clients volés avec 1 ETH de mise | Patron Checks-Effects-Interactions et verrou anti-réentrance | 4/4 tests réussis |
| 2 | Contrôle d'accès manquant | SWC-105 / SWC-106 | Critique | Prise de contrôle du coffre et vol de ses 10 ETH | Modificateur `seulProprietaire` sur chaque fonction sensible | 5/5 tests réussis |
| 3 | Authentification par `tx.origin` | SWC-115 | Élevée | 10 ETH du portefeuille volés par hameçonnage | Authentification par `msg.sender` | 6/6 tests réussis |
| 4 | Rejeu de signature | SWC-121 | Élevée | Une autorisation de 1 ETH rejouée 10 fois (10 ETH payés), et acceptée par une seconde trésorerie | Nonce par signataire, échéance, domaine EIP-712 (OpenZeppelin `EIP712`, `ECDSA`, `Nonces`) | 11/11 tests réussis |
| 5 | Front-running (ordre des transactions) | SWC-114 | Moyenne | Récompense du quiz (1 ETH) volée par un copieur placé avant le joueur honnête dans le même bloc | Schéma engagement-révélation lié à l'adresse du joueur, avec délai | 6/6 tests réussis |
| 6 | Déni de service par appel externe en échec | SWC-113 | Élevée | Enchère bloquée définitivement par un contrat qui refuse les ethers | Remboursements « pull » + `ReentrancyGuard` d'OpenZeppelin | 5/5 tests réussis |

Échelle de sévérité utilisée :

- **Critique** : perte totale des fonds, exploitable par n'importe qui, sans condition préalable.
- **Élevée** : perte totale des fonds, mais l'attaque exige une action de la victime ; ou blocage définitif du contrat sans vol de fonds.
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
- **Coût.** Le verrou augmente le coût de `retirer()` d'environ 16 000 gaz (section 13).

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

Après l'audit Slither, `retirerTout()` émet son événement `RetraitTotal` **avant** l'envoi des ethers, et non plus après (section 10).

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
- **Détection par les outils.** Un contrôle d'accès manquant est une erreur de logique métier : un outil ne peut pas deviner qu'une fonction aurait dû être réservée. Les tests et la revue de code restent indispensables (section 10).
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

Après l'audit Slither, trois durcissements ont été ajoutés (section 10) :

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

Conclusion : la faille est démontrée sur la version vulnérable et corrigée sur la version sécurisée. Grâce au propriétaire `immutable`, un transfert coûte même moins de gaz qu'avant la correction (section 13).

### 6.8 Limites résiduelles

- **L'hameçonnage reste possible sous une autre forme.** La correction empêche un contrat intermédiaire d'agir au nom du propriétaire. Elle n'empêche pas un attaquant de convaincre le propriétaire de signer directement un appel `transferer(adresseAttaquant, montant)` sur son propre portefeuille. Ce risque relève de la vigilance de l'utilisateur et de l'interface (affichage clair des transactions avant signature).
- **Point unique de défaillance.** Comme pour le coffre, la sécurité repose sur la clé d'un seul compte.
- **`tx.origin` dans d'autres usages.** Certains contrats utilisent `tx.origin == msg.sender` pour vérifier que l'appelant est un compte humain et non un contrat. Depuis l'EIP-7702 (mise à jour Pectra), un compte peut porter du code : cette vérification n'est plus fiable et ne doit pas servir de mécanisme de sécurité.

## 7. Vulnérabilité n°4 : rejeu de signature

Fichiers : `contracts/vulnerable/TresorerieVulnerable.sol`, `contracts/fixed/TresorerieSecurisee.sol`, `test/04-rejeu-signature.test.js`.

### 7.1 Description

`TresorerieVulnerable` permet au propriétaire d'autoriser des paiements **hors chaîne** : il signe le message « payer X ETH à Y » avec sa clé privée, sans envoyer de transaction. N'importe qui (le bénéficiaire, un service tiers) peut ensuite soumettre cette signature au contrat, qui vérifie qu'elle vient bien du propriétaire et effectue le paiement. Ce modèle (« méta-transaction ») évite au propriétaire de payer le gaz.

```solidity
function executerPaiement(address payable destinataire, uint256 montant, bytes calldata signature) external {
    bytes32 empreinte = keccak256(abi.encodePacked(destinataire, montant));   // message trop pauvre
    bytes32 messageSigne = MessageHashUtils.toEthSignedMessageHash(empreinte);
    require(ECDSA.recover(messageSigne, signature) == proprietaire, "Signature invalide");
    (bool ok, ) = destinataire.call{value: montant}("");                     // rien n'est mémorisé
    require(ok, "Echec envoi");
}
```

La vérification cryptographique est correcte (elle utilise `ECDSA` d'OpenZeppelin). Le problème est ce qui est signé, et ce qui n'est pas mémorisé :

| Élément absent | Conséquence |
|---|---|
| Nonce (numéro d'usage unique) | La même signature est acceptée autant de fois qu'on la soumet. |
| Adresse du contrat | La signature est valable sur toute autre trésorerie du même propriétaire. |
| chainId | La signature est valable sur une autre chaîne où le contrat existe. |
| Date limite | Une autorisation ancienne, oubliée ou annulée oralement reste valable pour toujours. |

Scénario d'attaque :

1. Le propriétaire déploie deux trésoreries (A et B) et dépose 10 ETH dans chacune.
2. Il signe une autorisation de 1 ETH pour un prestataire, destinée à la trésorerie A.
3. Le prestataire, malhonnête, soumet la signature dix fois à la trésorerie A : elle lui verse 10 ETH.
4. Il soumet la même signature à la trésorerie B, qui n'a jamais rien autorisé : elle paie aussi.

Aucun contrat d'attaque n'est nécessaire : une fois utilisée, la signature est d'ailleurs publique, car elle figure dans les données de la transaction.

### 7.2 Sévérité : élevée

- **Exploitabilité** : il suffit d'une seule signature légitime. Le bénéficiaire peut la rejouer sans aucune compétence technique. Les fonds partent vers le destinataire inscrit dans le message : un tiers peut rejouer la signature (et vider la trésorerie au profit du bénéficiaire), mais seul le bénéficiaire s'enrichit. L'attaque exige donc une action préalable de la victime (signer), d'où une sévérité élevée plutôt que critique.
- **Précédents réels** : la scission Ethereum / Ethereum Classic (2016) a permis de rejouer des transactions d'une chaîne sur l'autre, ce qui a conduit à l'EIP-155 (chainId dans les transactions). En 2022, environ 20 millions de jetons OP destinés à Wintermute ont été perdus sur Optimism après le rejeu, sur cette chaîne, d'une transaction de déploiement signée pour Ethereum. Le rejeu de signature figure dans le registre SWC (SWC-121).

### 7.3 Impact

- Perte de la totalité des fonds de la trésorerie, par rejeux successifs d'une petite autorisation.
- Toutes les instances du contrat signées par la même clé sont exposées : une autorisation pour A vide aussi B.
- Le propriétaire ne peut pas révoquer une autorisation : une fois signée, elle est valable pour toujours.

### 7.4 Cause racine

Une signature prouve **qui** a autorisé un message, pas **combien de fois** ni **où** il peut servir. Le contrat confond « la signature est valide » et « l'autorisation n'a pas encore été utilisée ». Le message signé doit contenir tout ce qui délimite l'autorisation : un identifiant d'usage unique (nonce), le contrat et la chaîne visés (domaine), une durée de validité (échéance). L'état du contrat doit garder la trace des autorisations consommées.

### 7.5 Preuve

Tests (dans `4 - Rejeu de signature > TresorerieVulnerable`) :

- `FAILLE : la meme signature est rejouee jusqu'a vider la tresorerie` : une autorisation de 1 ETH soumise 10 fois, la trésorerie A passe de 10 ETH à 0 ;
- `FAILLE : la signature est rejouee sur une autre instance du contrat` : la signature destinée à A fait payer 1 ETH à la trésorerie B ;
- `FAILLE : une signature ancienne n'expire jamais` : un an plus tard (temps avancé avec `time.increase`), la signature est toujours acceptée.

Le test `refuse une signature d'un autre signataire` montre en complément que la vérification ECDSA fonctionne : un attaquant ne peut pas fabriquer une autorisation à partir de rien. La faille n'est pas cryptographique.

### 7.6 Correction

`TresorerieSecurisee` s'appuie sur trois briques d'OpenZeppelin : `EIP712` (données structurées et séparation de domaine), `ECDSA` (récupération du signataire) et `Nonces` (un compteur par signataire).

```solidity
bytes32 public constant PAIEMENT_TYPEHASH =
    keccak256("Paiement(address destinataire,uint256 montant,uint256 nonce,uint256 echeance)");

constructor() EIP712("TresorerieSecurisee", "1") { proprietaire = msg.sender; }

function executerPaiement(address payable destinataire, uint256 montant, uint256 echeance, bytes calldata signature) external {
    require(block.timestamp <= echeance, "Signature expiree");          // 1. échéance
    require(destinataire != address(0), "Adresse zero interdite");
    uint256 nonce = _useNonce(proprietaire);                            // 2. nonce lu puis incrémenté
    bytes32 empreinte = _hashTypedDataV4(                               // 3. domaine EIP-712
        keccak256(abi.encode(PAIEMENT_TYPEHASH, destinataire, montant, nonce, echeance))
    );
    require(ECDSA.recover(empreinte, signature) == proprietaire, "Signature invalide");
    emit Paiement(destinataire, montant, nonce);
    (bool ok, ) = destinataire.call{value: montant}("");
    require(ok, "Echec envoi");
}
```

- **Nonce** : le contrat attend la signature du nonce **courant** du propriétaire, puis l'incrémente. Une signature déjà utilisée porte un ancien nonce : l'empreinte recalculée ne correspond plus, le signataire retrouvé n'est pas le propriétaire.
- **Échéance** : elle fait partie du message signé. Passé ce délai, la signature est refusée ; la modifier change l'empreinte et invalide la signature.
- **Domaine EIP-712** : l'empreinte inclut le nom et la version du contrat, le `chainId` et l'adresse du contrat (`verifyingContract`). Une signature pour la trésorerie A ne correspond à rien sur la trésorerie B, ni sur une autre chaîne. Le portefeuille du signataire affiche en outre chaque champ en clair au moment de signer.
- L'ordre Checks-Effects-Interactions est respecté : le nonce est consommé et l'événement émis avant l'envoi des ethers.

### 7.7 Résultat de validation

| Test | Résultat |
|---|---|
| `TresorerieVulnerable > fonctionne normalement pour un paiement autorise` | Réussi : un relayeur soumet la signature, le prestataire reçoit 1 ETH. |
| `TresorerieVulnerable > FAILLE : la meme signature est rejouee jusqu'a vider la tresorerie` | Réussi : l'attaque fonctionne, la faille est démontrée. |
| `TresorerieVulnerable > FAILLE : la signature est rejouee sur une autre instance du contrat` | Réussi : la trésorerie B paie sur la foi d'une signature destinée à A. |
| `TresorerieVulnerable > FAILLE : une signature ancienne n'expire jamais` | Réussi : signature acceptée un an plus tard. |
| `TresorerieVulnerable > refuse une signature d'un autre signataire` | Réussi : appel rejeté avec `Signature invalide`. |
| `TresorerieSecurisee > fonctionne normalement : paiements successifs avec des nonces croissants` | Réussi : deux paiements légitimes (nonces 0 puis 1), événement `Paiement` émis avec le nonce. |
| `TresorerieSecurisee > CORRECTION : la meme signature ne peut pas etre rejouee` | Réussi : le rejeu est rejeté (`Signature invalide`), seul 1 ETH est sorti. |
| `TresorerieSecurisee > CORRECTION : la signature est refusee par une autre instance du contrat` | Réussi : la trésorerie B (nonce 0 elle aussi) rejette la signature, ses 10 ETH restent intacts. |
| `TresorerieSecurisee > CORRECTION : une signature expiree est refusee` | Réussi : rejet avec `Signature expiree` ; repousser l'échéance donne `Signature invalide`. |
| `TresorerieSecurisee > CORRECTION : refuse une signature d'un autre signataire` | Réussi : appel rejeté avec `Signature invalide`. |
| `TresorerieSecurisee > refuse une signature dont le montant a ete modifie` | Réussi : transformer 1 ETH en 10 ETH invalide la signature. |

Conclusion : les trois formes de rejeu (même contrat, autre instance, signature périmée) sont démontrées sur la version vulnérable et bloquées sur la version sécurisée, sans gêner les paiements légitimes.

### 7.8 Limites résiduelles

- **Ordre imposé des signatures.** Le nonce est séquentiel : si le propriétaire signe deux autorisations (nonces 0 et 1), la seconde ne peut pas être utilisée avant la première. Des nonces non ordonnés (bitmap, comme dans Permit2) lèveraient cette contrainte.
- **Pas de révocation explicite.** Le propriétaire ne peut annuler une autorisation signée qu'en attendant son échéance, ou en faisant consommer son nonce par une autre signature. Une fonction d'annulation (incrémenter son propre nonce) serait utile.
- **Clé unique.** Toute la sécurité repose sur la clé du propriétaire : une signature arrachée par hameçonnage reste valable jusqu'à son échéance. Les échéances doivent donc rester courtes.
- **Comptes-contrats.** Seules les signatures ECDSA de comptes classiques sont acceptées. Un propriétaire qui serait un portefeuille multi-signatures devrait passer par `SignatureChecker` (ERC-1271).
- **Coût.** L'écriture du nonce et le calcul EIP-712 ajoutent entre 6 000 et 23 000 gaz par paiement (section 13).

## 8. Vulnérabilité n°5 : front-running (ordre des transactions)

Fichiers : `contracts/vulnerable/QuizVulnerable.sol`, `contracts/fixed/QuizSecurise.sol`, `test/05-front-running.test.js`.

### 8.1 Description

`QuizVulnerable` est un jeu : le créateur dépose une récompense de 1 ETH et publie l'empreinte `keccak256` de la réponse. Le premier compte qui envoie la bonne réponse avec `repondre()` gagne la récompense.

```solidity
function repondre(string calldata reponse) external {
    require(gagnant == address(0), "Quiz termine");
    require(keccak256(bytes(reponse)) == empreinteReponse, "Mauvaise reponse");
    gagnant = msg.sender;
    ...  // envoi de la récompense
}
```

Une transaction n'est pas exécutée dès son envoi : elle attend d'abord dans une file publique (la mempool), visible par tous les nœuds. Le validateur qui produit le bloc choisit ensuite l'ordre des transactions, en pratique par pourboire (priority fee) décroissant. La réponse étant envoyée **en clair**, quiconque observe la mempool peut la lire et la renvoyer en payant un pourboire plus élevé.

Scénario d'attaque :

1. Le joueur honnête trouve la réponse et envoie `repondre("ethereum")` avec un pourboire de 1 gwei.
2. Le copieur lit cette transaction dans le bloc en attente.
3. Il envoie exactement les mêmes données depuis son propre compte, avec un pourboire de 50 gwei.
4. Le bloc est produit : la copie est placée **avant** la transaction honnête. Le copieur gagne, la transaction honnête échoue avec `Quiz termine` (et le joueur paie tout de même le gaz).

Aucun contrat d'attaque n'est nécessaire. Dans le test, la mempool est simulée en désactivant le minage automatique de Hardhat (`evm_setAutomine false`) : les transactions restent en attente jusqu'à l'appel de `evm_mine`, et le nœud les range par pourboire décroissant.

### 8.2 Sévérité : moyenne

- **Exploitabilité** : l'attaque est entièrement automatisable (des robots surveillent la mempool en permanence), mais elle exige d'observer la mempool au bon moment et de payer un pourboire plus élevé que la victime.
- **Impact limité** : la victime ne perd pas de fonds déposés, seulement le gain qu'elle aurait dû obtenir et le gaz de sa transaction échouée. D'où une sévérité moyenne. Dans d'autres contrats (échanges décentralisés, liquidations, enchères), la même dépendance à l'ordre des transactions peut causer des pertes bien plus lourdes.
- **Précédents réels** : le phénomène de MEV (Maximal Extractable Value) est massif sur Ethereum. L'article « Ethereum is a Dark Forest » (2020) raconte comment une transaction de sauvetage de fonds a été copiée et devancée par un robot en quelques secondes.

### 8.3 Impact

- Le joueur honnête perd la récompense au profit du copieur, qui n'a fourni aucun effort.
- Le joueur honnête paie le gaz d'une transaction qui échoue.
- La confiance dans le jeu disparaît : toute bonne réponse publiée peut être volée.

### 8.4 Cause racine

Le contrat récompense **le premier qui envoie une information**, alors que cette information est publique dès l'envoi de la transaction, avant son exécution. Le contrat ne peut pas distinguer l'auteur de la réponse de celui qui l'a copiée : il ne voit que `msg.sender` et l'ordre fixé par le validateur. Il suppose à tort que l'ordre d'exécution reflète l'ordre d'envoi, et que les données d'une transaction en attente sont secrètes.

### 8.5 Preuve

Test : `5 - Front-running (ordre des transactions) > QuizVulnerable > FAILLE : un copieur lit la reponse en attente et passe devant le joueur honnete`.

Ce que le test vérifie :

- le minage automatique est désactivé, puis le joueur honnête envoie la bonne réponse ;
- le copieur lit le bloc en attente (`eth_getBlockByNumber("pending")`) et décode la réponse en clair ;
- il renvoie les mêmes données avec un pourboire 50 fois plus élevé, puis un bloc est miné ;
- les deux transactions sont dans le même bloc, la copie avec un indice plus petit (placée avant) ;
- la copie réussit, la transaction honnête échoue ;
- `gagnant()` vaut l'adresse du copieur et le quiz a versé sa récompense.

Le minage automatique est réactivé après chaque test (`afterEach`).

### 8.6 Correction

`QuizSecurise` remplace l'envoi direct de la réponse par un schéma **engagement-révélation** (commit-reveal), en deux transactions :

```solidity
// Phase 1 : le joueur publie seulement une empreinte. La réponse reste cachée.
function engager(bytes32 empreinte) external {
    engagements[msg.sender] = Engagement(empreinte, block.timestamp);
}

// Phase 2 : après le délai, il révèle la réponse et son secret.
function reveler(string calldata reponse, bytes32 secret) external {
    Engagement memory e = engagements[msg.sender];
    require(e.date != 0, "Aucun engagement");
    require(block.timestamp >= e.date + DELAI_REVELATION, "Revelation trop tot");
    require(keccak256(abi.encode(reponse, secret, msg.sender)) == e.empreinte, "Engagement invalide");
    require(keccak256(bytes(reponse)) == empreinteReponse, "Mauvaise reponse");
    gagnant = msg.sender;
    ...
}
```

Pourquoi copier ne sert plus à rien :

- **Copier l'engagement** : l'empreinte copiée est `keccak256(réponse, secret, adresse du joueur)`. Enregistrée au nom du copieur, elle ne pourra jamais être révélée par lui, car `reveler()` recalcule l'empreinte avec `msg.sender`. Le secret empêche aussi de tester les réponses possibles à partir de l'empreinte.
- **Copier la révélation** : le copieur n'a pas d'engagement correspondant à son adresse. Sa copie échoue, même placée en premier dans le bloc.
- **S'engager après avoir lu la réponse** : le délai (`DELAI_REVELATION`, 1 minute) interdit de s'engager et de révéler dans le même bloc. Le temps que le délai s'écoule, le joueur honnête a déjà gagné.

L'ordre Checks-Effects-Interactions est respecté : le gagnant est enregistré et l'engagement effacé avant l'envoi de la récompense.

### 8.7 Résultat de validation

| Test | Résultat |
|---|---|
| `QuizVulnerable > fonctionne normalement pour un joueur honnete` | Réussi : mauvaise réponse refusée, bonne réponse récompensée (1 ETH). |
| `QuizVulnerable > FAILLE : un copieur lit la reponse en attente et passe devant le joueur honnete` | Réussi : l'attaque fonctionne, la faille est démontrée. |
| `QuizSecurise > fonctionne normalement : engagement puis revelation apres le delai` | Réussi : révélation immédiate refusée (`Revelation trop tot`), puis acceptée après le délai ; le joueur reçoit 1 ETH. |
| `QuizSecurise > refuse une mauvaise reponse et un engagement incoherent` | Réussi : `Engagement invalide` puis `Mauvaise reponse`. |
| `QuizSecurise > CORRECTION : copier les transactions en attente ne permet pas de gagner` | Réussi : la copie de l'engagement puis la copie de la révélation passent en premier dans leur bloc, mais la révélation copiée échoue ; le joueur honnête gagne. |
| `QuizSecurise > CORRECTION : s'engager apres avoir lu la reponse est trop tard` | Réussi : le copieur s'engage avec la réponse lue, mais sa révélation dans le même bloc échoue ; le joueur honnête gagne. |

Conclusion : la même manœuvre d'ordonnancement (minage automatique désactivé, copie avec un pourboire plus élevé) fait gagner le copieur sur la version vulnérable, et échoue sur la version sécurisée.

### 8.8 Limites résiduelles

- **Réponse devinable.** L'empreinte de la réponse est publique dans les deux versions. Si la réponse appartient à un petit ensemble (un mot courant, un nombre), n'importe qui peut la retrouver en essayant toutes les possibilités hors chaîne. Le schéma engagement-révélation ne protège que contre la copie, pas contre la recherche exhaustive.
- **Course entre joueurs honnêtes.** Si deux joueurs se sont engagés avec la bonne réponse, le premier à révéler gagne : la révélation reste sensible à l'ordre des transactions entre eux. Récompenser l'engagement le plus ancien parmi les révélations valides, après une phase de révélation fermée, supprimerait cette course.
- **Censure.** Un validateur peut retarder ou exclure une transaction. Le schéma ne protège pas contre un validateur malveillant qui censure la révélation du joueur honnête.
- **Délai basé sur l'horodatage.** `block.timestamp` peut être légèrement ajusté par le validateur ; un délai de quelques secondes ne serait pas fiable. Une minute laisse une marge suffisante dans ce laboratoire.
- **Ergonomie et coût.** Deux transactions au lieu d'une, un secret à conserver entre les deux phases, et un coût total plus que doublé (section 13).

## 9. Vulnérabilité n°6 : déni de service par appel externe en échec

Fichiers : `contracts/vulnerable/EnchereVulnerable.sol`, `contracts/fixed/EnchereSecurisee.sol`, `contracts/attackers/AttaquantBlocage.sol`, `test/06-deni-de-service.test.js`.

### 9.1 Description

`EnchereVulnerable` est une enchère de type « roi de la colline » : chaque offre doit dépasser la meilleure offre, et le contrat rembourse immédiatement l'ancien meneur (« push payment »).

```solidity
function encherir() external payable {
    require(msg.value > meilleureOffre, "Offre trop basse");
    address ancienMeneur = meneur;
    uint256 ancienneOffre = meilleureOffre;
    meneur = msg.sender;
    meilleureOffre = msg.value;
    if (ancienMeneur != address(0)) {
        (bool ok, ) = ancienMeneur.call{value: ancienneOffre}("");
        require(ok, "Remboursement impossible");   // le succès est obligatoire
    }
}
```

Le remboursement est un appel externe vers une adresse choisie par un utilisateur. Si cette adresse est un contrat qui refuse les ethers, l'appel échoue, le `require` annule toute la transaction, et la nouvelle offre est rejetée.

Scénario d'attaque :

1. Alice propose 1 ETH.
2. L'attaquant déploie `AttaquantBlocage` et propose 2 ETH par son intermédiaire. Alice est remboursée normalement ; le contrat bloqueur devient meneur.
3. La fonction `receive()` du bloqueur rejette systématiquement les ethers.
4. Bob propose 3 ETH : le remboursement du bloqueur échoue, l'offre de Bob est annulée. Carole propose 10 ETH : même résultat.
5. Le bloqueur reste meneur pour toujours, avec 2 ETH.

### 9.2 Sévérité : élevée

- **Exploitabilité** : n'importe qui peut bloquer l'enchère, avec un contrat de quelques lignes et une seule offre. Aucun privilège n'est nécessaire.
- **Pas de vol** : l'attaquant ne gagne pas d'argent (ses 2 ETH sont eux aussi bloqués), mais il fige définitivement le contrat. Selon l'échelle de la section 3, un blocage définitif sans vol de fonds est classé élevé.
- **Précédents** : la documentation officielle de Solidity illustre précisément ce piège avec un contrat « roi de la colline » et recommande le modèle de retrait (« withdrawal pattern »). Le contrat « King of the Ether Throne » (2016) a connu l'autre face du problème : ses envois vers des portefeuilles-contrats échouaient sans être vérifiés, les paiements n'arrivaient pas et les ethers restaient dans le contrat. Son post-mortem recommande lui aussi les remboursements « pull ».

### 9.3 Impact

- L'enchère est gelée : plus aucune offre ne peut aboutir, quel que soit son montant.
- L'attaquant gagne l'enchère par défaut, pour un prix inférieur à ce que d'autres étaient prêts à payer.
- Dans un vrai contrat d'enchère, le vendeur perd la vente au juste prix ; dans un contrat qui rembourse plusieurs personnes dans une boucle, un seul destinataire défaillant bloquerait tous les autres.

### 9.4 Cause racine

Le bon fonctionnement du contrat dépend du **bon vouloir d'un tiers** : le succès de l'appel externe vers l'ancien meneur est obligatoire pour que n'importe quel autre utilisateur puisse agir. Le contrat mélange deux opérations indépendantes (enregistrer une nouvelle offre, rembourser l'ancienne) dans une même transaction, et l'échec de la seconde annule la première. Un appel externe peut toujours échouer : destinataire sans `receive()`, `receive()` qui rejette, ou qui consomme tout le gaz.

### 9.5 Preuve

Test : `6 - Deni de service (appel externe en echec) > EnchereVulnerable > FAILLE : un contrat qui refuse les ethers bloque definitivement l'enchere`.

Ce que le test vérifie :

- Alice propose 1 ETH, puis le bloqueur propose 2 ETH et devient meneur ;
- l'offre de Bob (3 ETH) est rejetée avec `Remboursement impossible` ;
- l'offre de Carole (10 ETH) est rejetée de la même façon ;
- le bloqueur reste meneur, et la meilleure offre reste 2 ETH.

### 9.6 Correction

`EnchereSecurisee` applique le modèle **« pull payment »** (retrait à l'initiative du bénéficiaire) : `encherir()` ne fait plus aucun appel externe. L'ancienne offre est simplement créditée à l'ancien meneur, qui la retire lui-même quand il le souhaite.

```solidity
mapping(address => uint256) public remboursements;

function encherir() external payable {
    require(msg.value > meilleureOffre, "Offre trop basse");
    if (meneur != address(0)) {
        remboursements[meneur] += meilleureOffre;   // crédit, pas d'envoi
    }
    meneur = msg.sender;
    meilleureOffre = msg.value;
}

function retirerRemboursement() external nonReentrant {
    uint256 montant = remboursements[msg.sender];
    require(montant > 0, "Rien a retirer");
    remboursements[msg.sender] = 0;                 // effet avant l'interaction
    (bool ok, ) = msg.sender.call{value: montant}("");
    require(ok, "Echec envoi");
}
```

Si l'envoi échoue dans `retirerRemboursement()`, seule la transaction de l'appelant est annulée : un destinataire qui refuse les ethers ne bloque plus que ses propres fonds. Le retrait suit l'ordre Checks-Effects-Interactions et porte le modificateur `nonReentrant` du `ReentrancyGuard` d'OpenZeppelin, en défense en profondeur.

### 9.7 Résultat de validation

| Test | Résultat |
|---|---|
| `EnchereVulnerable > fonctionne normalement : l'ancien meneur est rembourse` | Réussi : Alice est remboursée de 1 ETH quand Bob surenchérit ; une offre trop basse est refusée. |
| `EnchereVulnerable > FAILLE : un contrat qui refuse les ethers bloque definitivement l'enchere` | Réussi : l'attaque fonctionne, la faille est démontrée. |
| `EnchereSecurisee > fonctionne normalement : offres successives et retrait des remboursements` | Réussi : les offres dépassées sont créditées, Alice et Bob retirent leurs fonds, un second retrait est refusé (`Rien a retirer`). |
| `EnchereSecurisee > CORRECTION : le contrat bloqueur ne peut plus empecher les nouvelles offres` | Réussi : Bob puis Carole surenchérissent, Carole devient meneuse, le bloqueur est simplement crédité de 2 ETH. |
| `EnchereSecurisee > CORRECTION : les encherisseurs depasses retirent leurs fonds malgre le bloqueur` | Réussi : Alice récupère 1 ETH et Bob 3 ETH ; le retrait du bloqueur échoue (`Echec envoi`) sans affecter personne d'autre. |

Conclusion : la faille est démontrée sur la version vulnérable et corrigée sur la version sécurisée. Le bloqueur ne pénalise plus que lui-même.

### 9.8 Limites résiduelles

- **Fonds du bloqueur immobilisés.** Un contrat qui refuse les ethers ne pourra jamais retirer son crédit. Ce n'est plus un problème de sécurité pour les autres, mais ces ethers restent dans le contrat. Permettre de retirer vers une autre adresse (`retirerVers(address)`) réglerait le cas d'un portefeuille-contrat légitime.
- **Action supplémentaire pour les utilisateurs.** Les enchérisseurs dépassés doivent penser à retirer leurs fonds, et payer le gaz de ce retrait.
- **Enchère sans fin.** Le jeu « roi de la colline » de ce laboratoire n'a ni date de fin ni vendeur : la meilleure offre reste dans le contrat. Une vraie enchère ajouterait une clôture et un retrait du vendeur, protégés de la même façon.
- **Autres formes de déni de service.** La correction traite l'échec d'un appel externe. Elle ne traite pas les dénis de service par épuisement du gaz (boucle sur un tableau qui grandit sans limite, SWC-128), absents de ce contrat mais fréquents ailleurs.
- **Coût.** Une surenchère coûte environ 13 000 gaz de plus, et le retrait est une transaction séparée (section 13).

## 10. Audit Slither

> **Note — mise à jour à venir.** Les résultats ci-dessous portent sur les trois premières vulnérabilités (commits `9acd5dc` et `c8a3c59`). Les contrats des vulnérabilités 4 à 6 (`TresorerieVulnerable`/`TresorerieSecurisee`, `QuizVulnerable`/`QuizSecurise`, `EnchereVulnerable`/`EnchereSecurisee`, `AttaquantBlocage`), les contrats de l'auditeur on-chain (`contracts/audit/`) et les bibliothèques OpenZeppelin qu'ils importent n'ont pas encore été analysés. Cette section sera mise à jour après la prochaine exécution du pipeline : nouveau total de findings, classification des nouveaux findings et vérification que les contrats corrigés ne présentent pas de finding de sévérité Haute, Moyenne ou Faible.

### Évolution
| Analyse | Commit | Findings |
|---|---|---|
| Analyse initiale | 9acd5dc | 25 |
| Après corrections des contrats sécurisés | c8a3c59 | 21 |

Les 4 findings supprimés concernaient les contrats corrigés : adresse zéro non vérifiée
(PortefeuilleSecurise), événements émis après l'appel externe (PortefeuilleSecurise,
CoffreSecurise) et variable `proprietaire` rendue immutable (PortefeuilleSecurise).

### Classification des 21 findings restants
| ID | Détecteur | Sévérité | Contrat | Verdict | Justification |
|---|---|---|---|---|---|
| 1 | reentrancy-eth | Haute | BanqueVulnerable | Confirmé (volontaire) | Envoi d'ETH avant la mise à zéro du solde : réentrance démontrée par les tests. |
| 2 | tx-origin | Moyenne | PortefeuilleVulnerable | Confirmé (volontaire) | Authentification par tx.origin, contournable via un contrat intermédiaire. |
| 0 | arbitrary-send-eth | Haute | PortefeuilleVulnerable | Confirmé (volontaire) | Conséquence de la faille tx.origin. |
| 4, 5 | missing-zero-check | Faible | Contrats vulnérables | Confirmé, secondaire | Vrai, mais mineur à côté des failles principales. |
| 6, 7, 8 | reentrancy-events | Faible | Contrats vulnérables | Confirmé, secondaire | Événement émis après un appel externe. |
| 20 | immutable-states | Optimisation | PortefeuilleVulnerable | Confirmé, non corrigé | Laissé tel quel : contrat volontairement vulnérable. |
| 9-15 | low-level-calls | Informatif | Tous | Faux positif | `.call` est la méthode recommandée pour envoyer de l'ETH. |
| 16-19 | missing-inheritance | Informatif | Banques, portefeuilles | Faux positif | Ressemblance avec une interface déclarée dans un contrat d'attaque. |
| 3, 14 | divers | Faible / Informatif | Contrats d'attaque | Hors périmètre | Outils de laboratoire, pas du code à protéger. |

### Validation des corrections
Les contrats corrigés (BanqueSecurisee, PortefeuilleSecurise, CoffreSecurise) ne présentent
plus que des findings informatifs identifiés comme faux positifs. Aucun finding de
sévérité Haute, Moyenne ou Faible.

### Limite de l'analyse statique
Slither n'a pas détecté la faille de contrôle d'accès de CoffreVulnerable
(n'importe qui peut se nommer propriétaire). Seuls les tests automatisés la mettent
en évidence : l'analyse statique ne remplace pas les tests.

## 11. Auditeur on-chain (EtherShieldAuditor)

Fichiers : `contracts/audit/` (`AuditModules.sol`, `ActeurAudit.sol`, six modules, `EtherShieldAuditor.sol`), `scripts/lib/preparer-audit.js`, `scripts/audit-onchain.js`, `test/07-auditeur-onchain.test.js`.

### 11.1 Objectif

Les tests Hardhat prouvent les failles et les corrections depuis JavaScript. L'auditeur on-chain fait la même démonstration **depuis la blockchain elle-même** : un contrat Solidity déploie chaque contrat vulnérable et rejoue l'attaque (faille confirmée), déploie le contrat corrigé et rejoue la même attaque (correction validée), puis enregistre un rapport structuré on-chain. Le résultat est lisible par n'importe qui (`getReport()`, `summary()`, `renderReport()`) et chaque constat est publié dans un événement.

L'auditeur est exécuté à chaque push par le pipeline (section 12.3).

### 11.2 Architecture

```text
EtherShieldAuditor ── runFullAudit() ──┬─> ModuleReentrance      (BanqueVulnerable / BanqueSecurisee / AttaquantReentrance)
                                       ├─> ModuleControleAcces   (CoffreVulnerable / CoffreSecurise)
                                       ├─> ModuleTxOrigin        (PortefeuilleVulnerable / PortefeuilleSecurise / AttaquantPhishing)
                                       ├─> ModuleRejeuSignature  (TresorerieVulnerable / TresorerieSecurisee)
                                       ├─> ModuleFrontRunning    (QuizVulnerable / QuizSecurise)
                                       └─> ModuleDeniDeService   (EnchereVulnerable / EnchereSecurisee / AttaquantBlocage)
```

| Élément | Rôle |
|---|---|
| `Finding` (`AuditModules.sol`) | Constat : `id`, `title`, `severity`, `location`, `rootCause`, `fix`, `exploitSucceeded`, `fixBlocksExploit`, `vulnerableAddr`, `fixedAddr`. |
| `IAuditModule` | Interface d'un module : `run()` (payable, renvoie un `Finding`) et `fondsRequis()` (ETH fictif nécessaire). |
| Modules | Un par vulnérabilité. Chacun utilise les contrats **existants** des dossiers `vulnerable`, `fixed` et `attackers`, sans les modifier. |
| `ActeurAudit` | Contrat auxiliaire qui joue un utilisateur distinct (attaquant, joueur, enchérisseur). Dans une transaction, un module n'a qu'une adresse ; les scénarios ont besoin de plusieurs `msg.sender`. |
| `EtherShieldAuditor` | Exécute les modules, stocke les constats, émet `FindingReported` pour chacun et `AuditTermine` à la fin, rend l'ETH restant à l'appelant. |

Déroulement de `runFullAudit()` :

1. vérifie que l'audit n'a pas déjà eu lieu et que l'ETH fictif joint couvre la somme des `fondsRequis()` (30 ETH) ;
2. appelle `run()` de chaque module avec sa part d'ETH ;
3. stocke chaque `Finding` et émet `FindingReported` ;
4. rend à l'appelant tout l'ETH présent dans l'auditeur et émet `AuditTermine(appelant, fondsRecus, fondsRendus)`.

Chaque module rejoue le scénario du test Hardhat correspondant. Les attaques sur les versions corrigées sont lancées dans des blocs `try/catch` : un rejet devient `fixBlocksExploit = true` au lieu d'interrompre l'audit. Les modules vérifient aussi le message d'erreur attendu (`Pas le proprietaire`, `Signature invalide`...), l'état des fonds et, quand le scénario le prévoit, que l'usage légitime fonctionne toujours sur la version corrigée (retrait du client, paiement signé valide, victoire du joueur honnête, retrait des enchérisseurs dépassés). Une correction qui bloquerait tout, y compris les utilisateurs honnêtes, ne serait pas validée.

À l'inverse, un module qui échoue pour une raison de configuration (module non préparé, fonds insuffisants, mauvais appelant) fait échouer tout l'audit : c'est un problème de mise en place, pas un constat.

### 11.3 Choix de conception

Trois scénarios ne peuvent pas être rejoués tels quels dans une seule transaction. Les choix retenus sont expliqués en commentaire dans chaque module.

**`ModuleTxOrigin` : les portefeuilles appartiennent à l'EOA qui lance l'audit.** Pendant l'audit, `tx.origin` est le compte externe qui appelle `runFullAudit()`. Un portefeuille déployé par le module aurait le module pour propriétaire, qui ne peut jamais être `tx.origin` : l'attaque échouerait sur les deux versions et l'audit ne prouverait rien. Le script déploie donc les deux portefeuilles **avec le compte qui lancera l'audit**, les finance (10 ETH chacun) et donne leurs adresses au module. Le scénario devient fidèle à la réalité : le propriétaire signe une transaction qui aboutit au contrat piège. Le module refuse de s'exécuter si `tx.origin` n'est pas le propriétaire des portefeuilles.

**`ModuleRejeuSignature` : signatures produites hors chaîne.** Un contrat ne possède pas de clé privée et ne peut pas produire de signature ECDSA. Le script déploie et finance les quatre trésoreries avec un compte de test (qui en devient propriétaire), signe les autorisations avec ce compte (le module est le destinataire : il joue le prestataire malhonnête), fait signer une autorisation par un autre compte (cas « mauvais signataire »), puis transmet le tout au module avec `definirSignatures()`. Le temps ne pouvant pas avancer dans une transaction, le refus d'une signature expirée est vérifié avec une signature dont l'échéance est déjà passée ; l'absence d'expiration de la version vulnérable est structurelle (aucun champ de date).

**`ModuleFrontRunning` : ordre des transactions simulé.** `runFullAudit()` est une seule transaction : il n'y a ni mempool, ni pourboire, ni validateur qui réordonne. Le module **modélise** l'ordre : le joueur honnête prépare ses données d'appel, le copieur les lit et les exécute **en premier** (comme s'il avait payé un pourboire plus élevé), puis la transaction honnête s'exécute. Cela démontre la conséquence de l'ordre (le copieur gagne sur la version vulnérable, échoue sur la version corrigée), pas le mécanisme réel de la mempool, qui reste démontré par le test Hardhat 05. Le constat le signale dans son titre (« ordre des transactions SIMULE ») et dans sa cause racine. Par ailleurs, `QuizSecurise` impose un délai d'une minute entre l'engagement et la révélation : la phase d'engagement se fait dans une transaction séparée, `preparer()`, puis le script avance l'horloge du réseau local (`evm_increaseTime`) avant `runFullAudit()`.

La préparation hors chaîne est regroupée dans `scripts/lib/preparer-audit.js`, utilisé à la fois par le script et par le test 07 : les deux rejouent exactement la même mise en place.

### 11.4 Flux d'ETH fictif

| Module | ETH joint | Devenir |
|---|---:|---|
| Réentrance | 6 | Intégralement rendu (le butin revient au module, puis le client retire son dépôt de la banque corrigée). |
| Contrôle d'accès | 10 | Intégralement rendu. |
| `tx.origin` | 0 | Le module récupère les 10 ETH du portefeuille vulnérable (fonds de l'EOA). Les 10 ETH du portefeuille corrigé restent en place : c'est la preuve de la correction. |
| Rejeu de signature | 0 | Le module récupère 10 + 1 ETH des trésoreries vulnérables et 1 ETH du paiement légitime. Le reste des trésoreries corrigées (2 ETH) reste en place. |
| Front-running | 1 | Rendu, ainsi que la récompense du quiz corrigé (1 ETH, versée lors de `preparer()`). |
| Déni de service | 13 | 8 ETH restent immobilisés par construction : l'offre du bloqueur dans l'enchère vulnérable (2), l'offre de Carole et le crédit du bloqueur dans l'enchère corrigée (4 + 2). |

Avec 30 ETH joints, l'appelant reçoit 45 ETH en retour : 30 + 23 ETH récupérés de ses propres contrats préparés hors chaîne − 8 ETH immobilisés. Le test 07 vérifie ce montant exact, et que l'auditeur et les modules terminent avec un solde nul.

### 11.5 Script et intégration continue

`scripts/audit-onchain.js` :

1. refuse tout réseau autre que le réseau Hardhat local (chainId 31337), comme `scripts/deploy.js` ;
2. effectue la préparation hors chaîne (portefeuilles, trésoreries, signatures, engagement du quiz, avance de l'horloge) ;
3. déploie les six modules et l'auditeur ;
4. appelle `runFullAudit()` avec l'ETH fictif requis ;
5. affiche `renderReport()` et la synthèse, avec le gaz consommé ;
6. se termine avec le code 1 si une faille n'est pas confirmée ou si une correction ne bloque pas son attaque.

Dans le pipeline, l'étape « Audit on-chain (EtherShieldAuditor) » du job de tests lance ce script après les tests et copie le rapport dans le résumé de l'exécution. L'étape échoue si le script échoue, mais le rapport est publié avant.

Extrait du rapport rendu par le contrat :

```text
[Faille 3] Authentification par tx.origin (SWC-115)
  Severite      : Elevee
  Emplacement   : contracts/vulnerable/PortefeuilleVulnerable.sol : transferer()
  Cause racine  : tx.origin designe le signataire de la transaction et non l'appelant direct : ...
  Correction    : Authentification par msg.sender, proprietaire immutable (PortefeuilleSecurise).
  Version vulnerable : attaque REUSSIE -> faille confirmee (0x5fbd...0aa3)
  Version corrigee   : attaque BLOQUEE -> correction validee (0xe7f1...0512)
...
Synthese : 6 failles auditees, 6 confirmees sur les versions vulnerables, 6 corrections validees.
```

Le texte du rapport est sans accents : les chaînes Solidity ordinaires n'acceptent que l'ASCII.

### 11.6 Gaz

`runFullAudit()` consomme 10 600 998 gaz, soit 17,7 % de la limite de bloc du réseau Hardhat (60 000 000). Il reste aussi sous le plafond de 16 777 216 gaz par transaction introduit par l'EIP-7825 sur les réseaux récents. L'audit tient donc en une seule transaction ; il n'a pas été nécessaire de le découper. L'essentiel du coût vient des déploiements effectués dans les modules (une quinzaine de contrats audités et d'acteurs) et du stockage des textes des constats.

Coûts de préparation, mesurés par le rapport de gaz : déploiement de l'auditeur environ 2,4 millions de gaz, des modules de 1,3 à 4,2 millions, `ModuleFrontRunning.preparer()` 1 780 376, `ModuleRejeuSignature.definirSignatures()` environ 476 600.

### 11.7 Validation

Test : `test/07-auditeur-onchain.test.js`, 10 tests.

| Test | Ce qui est vérifié |
|---|---|
| `lance l'audit complet et stocke un constat par vulnerabilite` | 6 modules, 6 constats. |
| `summary() : 6 failles confirmees et 6 corrections validees` | `summary()` renvoie (6, 6, 6). |
| `chaque constat contient les bons champs` | Identifiant, sévérité, emplacement, textes non vides, deux drapeaux vrais, adresses distinctes désignant des contrats du bon type ; adresses des contrats préparés hors chaîne ; mention de la simulation pour le front-running. |
| `emet un evenement FindingReported par constat, puis AuditTermine` | Six événements `FindingReported` avec les bons arguments, puis `AuditTermine`. |
| `rend l'ETH fictif restant a l'appelant` | Montant rendu exact (45 ETH pour 30 joints), solde de l'appelant, auditeur et modules à zéro. |
| `renderReport() rend un rapport texte lisible` | Les six constats et la synthèse figurent dans le texte, sans aucun « NON ». |
| `tient dans une seule transaction, loin des limites de gaz` | Gaz inférieur au quart de la limite de bloc et au plafond EIP-7825. |
| `refuse un second audit et des fonds insuffisants` | `Audit deja effectue`, `Fonds fictifs insuffisants`. |
| `module tx.origin : l'audit doit etre lance par le proprietaire des portefeuilles` | Lancé par un autre compte, l'audit est refusé (`Portefeuilles non detenus par tx.origin`). |
| `detecte une correction inefficace (fixBlocksExploit = false)` | Un module `tx.origin` à qui l'on donne un portefeuille vulnérable comme « version corrigée » produit (1, 1, 0) et le texte « correction NON validee » : l'auditeur n'est pas un simple tampon. |

### 11.8 Limites

- **Scénarios connus uniquement.** L'auditeur rejoue des attaques écrites à l'avance contre des contrats connus. Il ne peut pas découvrir une nouvelle faille, ni prouver qu'un contrat corrigé est sûr face à une autre attaque. Un résultat « 6 corrections validées » signifie « ces six attaques précises échouent », rien de plus.
- **Ordre des transactions simulé.** Pour le front-running, l'ordre est modélisé à l'intérieur d'une transaction. La mempool, les pourboires et le réordonnancement par le validateur ne sont pas reproduits on-chain ; seul le test Hardhat 05 les démontre réellement.
- **Dépendance à une préparation hors chaîne.** Les failles `tx.origin` et rejeu de signature exigent des comptes externes (propriétaire des portefeuilles, clés de signature), et le front-running une avance de l'horloge. L'audit n'est donc pas autonome : il dépend du script de préparation, et ne peut pas être lancé par n'importe qui.
- **Exécution unique.** Un auditeur ne peut être exécuté qu'une fois (les portefeuilles et trésoreries préparés sont vidés, les nonces consommés). Le script déploie un nouvel ensemble à chaque lancement.
- **Fonds immobilisés.** 8 ETH fictifs restent dans les enchères auditées, par construction du scénario de déni de service.
- **Coût.** Plus de 10 millions de gaz pour une transaction : acceptable sur un réseau local, impensable sur un réseau public. L'auditeur est un outil de laboratoire, pas un service à déployer.
- **Réseau local uniquement.** L'auditeur déploie et attaque des contrats volontairement vulnérables ; le script refuse tout autre réseau que le réseau Hardhat local.

## 12. Exécution

### 12.1 Tests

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
npx hardhat test test/04-rejeu-signature.test.js
npx hardhat test test/05-front-running.test.js
npx hardhat test test/06-deni-de-service.test.js
npx hardhat test test/07-auditeur-onchain.test.js
```

Résultat obtenu : 47 tests réussis sur 47.

| Fichier de test | Tests |
|---|---|
| `01-reentrance.test.js` | 4 |
| `02-controle-acces.test.js` | 5 |
| `03-tx-origin.test.js` | 6 |
| `04-rejeu-signature.test.js` | 11 |
| `05-front-running.test.js` | 6 |
| `06-deni-de-service.test.js` | 5 |
| `07-auditeur-onchain.test.js` | 10 |

Les tests de front-running désactivent le minage automatique pendant le scénario (`evm_setAutomine false`) et le réactivent après chaque test, même en cas d'échec (`afterEach`).

Convention de nommage : un test `FAILLE` réussit quand l'attaque fonctionne sur le contrat vulnérable, un test `CORRECTION` réussit quand la même attaque échoue sur le contrat corrigé.

### 12.2 Déploiement sur un nœud local

```bash
# Terminal 1 : démarrer le nœud local (20 comptes de test avec 10 000 ETH fictifs chacun)
npx hardhat node

# Terminal 2 : déployer les 12 contrats (6 vulnérables, 6 corrigés)
npx hardhat run scripts/deploy.js --network localhost
```

Les deux quiz sont créés avec la réponse « ethereum » et une récompense fictive de 1 ETH. Le script refuse de s'exécuter sur un autre réseau que le réseau Hardhat local (chainId 31337).

Audit on-chain (section 11), sur le réseau en mémoire ou sur le nœud local :

```bash
npx hardhat run scripts/audit-onchain.js
npx hardhat run scripts/audit-onchain.js --network localhost
```

### 12.3 Intégration continue

À chaque push, le pipeline GitHub Actions installe les dépendances, compile les contrats, lance les tests avec le rapport de gaz, lance l'audit on-chain (étape « Audit on-chain (EtherShieldAuditor) », dont le rapport est copié dans le résumé de l'exécution), puis lance Slither. Le rapport de gaz (`rapport-gaz`) et le rapport Slither (`rapport-slither`) sont disponibles en artefacts de chaque exécution.

## 13. Analyse du gaz

### 13.1 Méthode

Le plugin `hardhat-gas-reporter` (inclus dans `hardhat-toolbox`) est activé dans `hardhat.config.js`. À chaque exécution de `npx hardhat test`, il mesure le gaz consommé par chaque fonction appelée et par chaque déploiement, puis écrit le résultat dans `gas-report.txt` à la racine du projet.

Conditions de mesure : Solidity 0.8.24, optimiseur désactivé, réseau local Hardhat. Les valeurs ci-dessous sont copiées du rapport généré. Seules les transactions réussies sont mesurées : les appels rejetés (attaques bloquées) n'apparaissent pas. Exception : dans les tests de front-running, les transactions en échec sont réellement minées (minage manuel), et le rapport les compte dans la colonne Min de `repondre()` et `reveler()`.

### 13.2 Tableau comparatif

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
| | `retirerRemboursement()` | — | 32 742 | — |

Pour les vulnérabilités 4 à 6, `gas-report.txt` donne un minimum et un maximum par fonction, car le coût dépend de la situation. Le tableau retient le cas représentatif : paiement soumis par un relayeur ; première offre (meneur vide) ou surenchère ; transaction gagnante pour le quiz. Ces valeurs ont été recoupées par une mesure isolée de chaque scénario.

Ces valeurs tiennent compte des durcissements appliqués après l'audit Slither (section 10). Ils n'ont changé le gaz que du portefeuille : déplacer l'événement de `CoffreSecurise.retirerTout()` avant l'envoi ne change pas son coût.

À titre d'information, le rapport mesure aussi les contrats d'attaque :

| Contrat d'attaque | Opération | Gaz |
|---|---|---:|
| `AttaquantReentrance` | Déploiement | 546 965 |
| | `attaquer()` (contre la banque vulnérable) | 140 064 |
| | `recupererButin()` | 28 400 |
| `AttaquantPhishing` | Déploiement | 224 862 |
| | `reclamerRecompense()` (contre le portefeuille vulnérable) | 38 442 |
| `AttaquantBlocage` | Déploiement | 352 157 |
| | `encherir()` (selon l'enchère visée et l'état de l'enchère) | 52 508 à 77 014 |

### 13.3 Interprétation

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

**Rejeu de signature : la correction coûte plus cher, surtout au premier paiement.**

- Le premier paiement coûte 23 376 gaz de plus. L'essentiel vient du nonce : passer un emplacement de stockage de 0 à une valeur non nulle coûte 20 000 gaz (plus 2 100 pour le premier accès).
- Les paiements suivants ne coûtent plus que 6 288 gaz de plus : modifier un emplacement déjà non nul est bien moins cher. Ce surcoût restant correspond au calcul de l'empreinte EIP-712 (hachage du type, de la structure puis du domaine) et à la vérification de l'échéance.
- Le déploiement coûte presque deux fois plus cher (+91,8 %) : le contrat embarque le code d'`EIP712` (nom et version, cache du séparateur de domaine, fonction standard `eip712Domain()`) et de `Nonces`.

Le surcoût est justifié : une autorisation de 1 ETH ne peut plus coûter 10 ETH à la trésorerie.

**Front-running : la correction coûte plus du double.**

- Gagner demande désormais deux transactions. Chacune paie le coût fixe de 21 000 gaz, ce qui explique à lui seul 21 000 gaz d'écart.
- `engager()` écrit deux emplacements de stockage neufs (l'empreinte et la date), soit environ 44 000 gaz.
- `reveler()` recalcule l'empreinte de l'engagement et efface l'engagement, ce qui donne droit à un remboursement partiel de gaz.
- Le déploiement coûte presque deux fois plus cher (+97,4 %), car le contrat contient deux fonctions de plus et davantage de vérifications.

Le surcoût (environ 73 000 gaz par partie gagnée) est le prix du schéma engagement-révélation : sans lui, la récompense revient au copieur.

**Déni de service : la correction déplace le coût vers le bénéficiaire.**

- La première offre coûte pratiquement la même chose dans les deux versions (−82 gaz) : il n'y a personne à rembourser.
- Une surenchère coûte 12 947 gaz de plus : au lieu d'envoyer les ethers (environ 9 000 gaz pour un transfert avec valeur), le contrat crédite l'ancien meneur dans `remboursements`, une écriture de stockage neuve (environ 22 000 gaz).
- Le remboursement lui-même devient une transaction séparée, payée par le bénéficiaire : 32 742 gaz. Sur un cycle complet (surenchère + retrait), le coût total passe de 42 767 à 88 456 gaz.
- Le déploiement coûte 71,3 % de plus, à cause de la fonction de retrait et du `ReentrancyGuard`.

Le surcoût est le prix de l'indépendance entre utilisateurs : personne ne peut plus bloquer l'enchère des autres.

### 13.4 Exemple de conversion du gaz en ETH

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

### 13.5 Limites

- Les mesures sont faites sans optimiseur. Avec l'optimiseur de Solidity activé, les valeurs absolues baisseraient, mais le sens des écarts resterait le même.
- La colonne « # calls » de `gas-report.txt` compte certaines transactions plusieurs fois avec cette version du plugin. Elle ne doit pas être utilisée ; pour les vulnérabilités 1 à 3, les valeurs de gaz sont identiques d'un appel à l'autre (colonnes Min et Max vides). Pour les vulnérabilités 4 à 6, Min et Max diffèrent selon la situation (premier usage d'un emplacement de stockage, appelant déjà « chaud », transaction en échec minée) : la colonne Avg n'a donc pas de sens, et le tableau 13.2 retient le cas représentatif.
- Les tests lancés contre un nœud local (`--network localhost`) réécrivent aussi `gas-report.txt`. Pour obtenir le rapport complet, relancer `npx hardhat test` sans option.

## 14. Recommandations générales

1. Appliquer systématiquement l'ordre Checks-Effects-Interactions dans toute fonction qui effectue un appel externe.
2. Protéger chaque fonction sensible par un contrôle d'accès explicite, et auditer la visibilité de toutes les fonctions.
3. Authentifier avec `msg.sender`, jamais avec `tx.origin`.
4. Pour toute signature vérifiée par un contrat, inclure un nonce, une échéance et un domaine EIP-712 (contrat et chaîne visés), et mémoriser les autorisations consommées.
5. Ne jamais supposer qu'une transaction en attente est secrète ni que l'ordre d'exécution suit l'ordre d'envoi ; utiliser un schéma engagement-révélation quand une information doit rester cachée jusqu'à son exécution.
6. Ne jamais faire dépendre une action d'un utilisateur du succès d'un appel externe vers un autre utilisateur ; préférer les remboursements « pull ».
7. S'appuyer sur des bibliothèques auditées (OpenZeppelin : `ReentrancyGuard`, `Ownable2Step`, `AccessControl`, `EIP712`, `ECDSA`, `Nonces`) plutôt que de réécrire ces mécanismes.
8. Combiner plusieurs méthodes de vérification : tests d'attaque, rejeu on-chain des attaques connues (auditeur), analyse statique (Slither) et revue de code. Aucune ne suffit seule : l'auditeur et les tests ne rejouent que des scénarios connus, Slither ne voit pas les erreurs de logique métier.
9. Automatiser ces vérifications dans un pipeline d'intégration continue, pour qu'elles soient rejouées à chaque modification.

## 15. Références

- SWC Registry : SWC-105, SWC-106, SWC-107, SWC-113, SWC-114, SWC-115, SWC-121 — https://swcregistry.io
- EIP-712, « Typed structured data hashing and signing » — https://eips.ethereum.org/EIPS/eip-712
- EIP-155, « Simple replay attack protection » — https://eips.ethereum.org/EIPS/eip-155
- D. Robinson et G. Konstantopoulos, « Ethereum is a Dark Forest » (2020) — https://www.paradigm.xyz/2020/08/ethereum-is-a-dark-forest
- « King of the Ether Throne », post-mortem (2016) — https://www.kingoftheether.com/postmortem.html
- OWASP Smart Contract Top 10 — https://owasp.org/www-project-smart-contract-top-10/
- Documentation Solidity, « Security Considerations » — https://docs.soliditylang.org/en/latest/security-considerations.html
- Documentation Solidity, « Common Patterns : Withdrawal from Contracts » — https://docs.soliditylang.org/en/latest/common-patterns.html
- Slither — https://github.com/crytic/slither
- Slither, liste des détecteurs — https://github.com/crytic/slither/wiki/Detector-Documentation
- OpenZeppelin Contracts — https://docs.openzeppelin.com/contracts
