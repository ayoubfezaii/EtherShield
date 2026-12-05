// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {Finding, ModuleAuditBase} from "./AuditModules.sol";
import {ActeurAudit} from "./ActeurAudit.sol";
import {QuizVulnerable} from "../vulnerable/QuizVulnerable.sol";
import {QuizSecurise} from "../fixed/QuizSecurise.sol";

/// @title Module d'audit n°5 : front-running (SWC-114) - SIMULATION de l'ordre des transactions
/// @notice Rejoue le scenario de test/05-front-running.test.js, avec une difference
///         essentielle : l'ordre des transactions est SIMULE.
/// @dev CHOIX DE CONCEPTION n°1 : simulation de l'ordre.
///      Tout ce qui se passe dans runFullAudit() tient en UNE transaction : il n'y a
///      pas de mempool, pas de pourboire, pas de validateur qui reordonne. On modelise
///      donc le front-running ainsi :
///        - le joueur honnete "prepare" sa transaction (les donnees d'appel) ;
///        - le copieur lit ces donnees et les execute EN PREMIER (comme s'il avait
///          paye un pourboire plus eleve) ;
///        - puis la transaction du joueur honnete s'execute.
///      Cela prouve la consequence de l'ordre (le copieur gagne), pas le mecanisme
///      reel de la mempool. La demonstration reelle, avec minage automatique
///      desactive et pourboires differents, reste le test Hardhat n°5.
///
///      CHOIX DE CONCEPTION n°2 : phase d'engagement preparee a l'avance.
///      QuizSecurise impose un delai (DELAI_REVELATION) entre l'engagement et la
///      revelation. Le temps ne peut pas avancer a l'interieur d'une transaction.
///      L'engagement se fait donc dans une transaction separee, preparer(), appelee
///      par le script AVANT runFullAudit(), puis le script fait avancer l'horloge du
///      reseau local. run() verifie ensuite les revelations.
///
///      Les participants (joueur honnete, copieur) sont des ActeurAudit : des
///      adresses distinctes pilotees par ce module.
contract ModuleFrontRunning is ModuleAuditBase {
    uint256 public constant RECOMPENSE = 1 ether;
    string public constant REPONSE = "ethereum";
    bytes32 public constant SECRET_HONNETE = keccak256("secret du joueur honnete");
    bytes32 public constant SECRET_COPIEUR = keccak256("secret du copieur");

    ActeurAudit public honnete;
    ActeurAudit public copieur;
    QuizSecurise public quizSecurise;
    uint256 public datePreparation;

    /// @dev Le quiz vulnerable est cree pendant run() : il faut sa recompense.
    function fondsRequis() external pure returns (uint256) {
        return RECOMPENSE;
    }

    /// @notice Phase 1 (transaction separee) : cree le quiz corrige et enregistre
    ///         l'engagement du joueur honnete, copie par le copieur.
    /// @dev Ordre simule : le copieur copie les donnees de l'engagement honnete et
    ///      les execute en premier. Son engagement contient l'adresse du joueur
    ///      honnete : il ne pourra jamais le reveler lui-meme.
    function preparer() external payable {
        require(address(quizSecurise) == address(0), "Deja prepare");
        require(msg.value == RECOMPENSE, "Recompense attendue : 1 ETH");

        honnete = new ActeurAudit();
        copieur = new ActeurAudit();
        quizSecurise = new QuizSecurise{value: msg.value}(keccak256(bytes(REPONSE)));

        bytes32 empreinte = quizSecurise.calculerEngagement(REPONSE, SECRET_HONNETE, address(honnete));
        bytes memory engagementHonnete = abi.encodeCall(QuizSecurise.engager, (empreinte));

        copieur.appeler(address(quizSecurise), engagementHonnete); // la copie passe "devant"
        honnete.appeler(address(quizSecurise), engagementHonnete);
        datePreparation = block.timestamp;
    }

    function run() external payable returns (Finding memory f) {
        require(address(quizSecurise) != address(0), "Module non prepare : appeler preparer()");
        require(
            block.timestamp >= datePreparation + quizSecurise.DELAI_REVELATION(),
            "Delai de revelation non ecoule"
        );
        require(msg.value >= RECOMPENSE, "Fonds insuffisants");

        (bool exploit, address vulnerable) = _auditerVulnerable();

        f = Finding({
            id: 5,
            title: "Front-running (SWC-114) - ordre des transactions SIMULE",
            severity: "Moyenne",
            location: "contracts/vulnerable/QuizVulnerable.sol : repondre()",
            rootCause: "La reponse est en clair dans la transaction en attente : un copieur la renvoie avec un pourboire plus eleve et passe devant. (Audit on-chain : ordre simule dans une seule transaction ; demonstration reelle de la mempool : test Hardhat 05.)",
            fix: "Schema engagement-revelation lie a l'adresse du joueur, avec delai de revelation (QuizSecurise).",
            exploitSucceeded: exploit,
            fixBlocksExploit: _auditerCorrige(),
            vulnerableAddr: vulnerable,
            fixedAddr: address(quizSecurise)
        });

        honnete.rendre();
        copieur.rendre();
        _rendreFonds();
    }

    /// @dev Faille confirmee si le copieur, execute en premier, gagne et si la
    ///      transaction du joueur honnete echoue ensuite avec "Quiz termine".
    function _auditerVulnerable() internal returns (bool exploit, address adresse) {
        QuizVulnerable quiz = new QuizVulnerable{value: RECOMPENSE}(keccak256(bytes(REPONSE)));
        bytes memory transactionHonnete = abi.encodeCall(QuizVulnerable.repondre, (REPONSE));

        // Ordre simule : la copie s'execute avant l'originale.
        try copieur.appeler(address(quiz), transactionHonnete) {} catch {
            return (false, address(quiz));
        }

        bool honneteEchoue;
        try honnete.appeler(address(quiz), transactionHonnete) {
            honneteEchoue = false;
        } catch Error(string memory raison) {
            honneteEchoue = _memeTexte(raison, "Quiz termine");
        } catch {
            honneteEchoue = false;
        }

        exploit = honneteEchoue && quiz.gagnant() == address(copieur) && address(copieur).balance == RECOMPENSE;
        adresse = address(quiz);
    }

    /// @dev Correction validee si : la revelation copiee echoue (engagement
    ///      invalide), un engagement fait apres lecture de la reponse est trop
    ///      tardif, et le joueur honnete gagne.
    function _auditerCorrige() internal returns (bool) {
        bytes memory revelationHonnete = abi.encodeCall(QuizSecurise.reveler, (REPONSE, SECRET_HONNETE));

        // 1) Le copieur execute la revelation du joueur avant lui.
        bool copieRefusee = _echoueAvec(copieur, revelationHonnete, "Engagement invalide");

        // 2) Le copieur lit la reponse dans ces donnees, s'engage avec elle et
        //    tente de reveler immediatement (toujours avant le joueur honnete).
        (string memory reponseLue, ) = abi.decode(_sansSelecteur(revelationHonnete), (string, bytes32));
        bytes32 empreinteCopieur = quizSecurise.calculerEngagement(reponseLue, SECRET_COPIEUR, address(copieur));
        copieur.appeler(address(quizSecurise), abi.encodeCall(QuizSecurise.engager, (empreinteCopieur)));
        bool tropTard = _echoueAvec(
            copieur,
            abi.encodeCall(QuizSecurise.reveler, (reponseLue, SECRET_COPIEUR)),
            "Revelation trop tot"
        );

        // 3) La transaction du joueur honnete s'execute enfin.
        try honnete.appeler(address(quizSecurise), revelationHonnete) {} catch {
            return false;
        }

        return copieRefusee && tropTard && quizSecurise.gagnant() == address(honnete);
    }

    /// @dev Vrai si l'appel de `acteur` echoue avec exactement le message `attendu`.
    function _echoueAvec(ActeurAudit acteur, bytes memory donnees, string memory attendu)
        internal
        returns (bool)
    {
        try acteur.appeler(address(quizSecurise), donnees) {
            return false;
        } catch Error(string memory raison) {
            return _memeTexte(raison, attendu);
        } catch {
            return false;
        }
    }

    /// @dev Retire les 4 octets du selecteur de fonction pour decoder les arguments,
    ///      comme le ferait un copieur qui lit une transaction en attente.
    function _sansSelecteur(bytes memory donnees) internal pure returns (bytes memory arguments) {
        arguments = new bytes(donnees.length - 4);
        for (uint256 i = 0; i < arguments.length; i++) {
            arguments[i] = donnees[i + 4];
        }
    }
}
