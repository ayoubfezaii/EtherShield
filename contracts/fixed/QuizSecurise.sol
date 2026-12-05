// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

/// @title Quiz securise - correction du front-running par engagement-revelation
/// @notice Meme jeu que QuizVulnerable, en deux phases (schema "commit-reveal") :
///           1. engager() : le joueur publie seulement une empreinte
///              keccak256(reponse, secret, adresse du joueur). La reponse reste cachee.
///           2. reveler() : apres un delai, le joueur revele reponse et secret.
///              Le contrat recalcule l'empreinte avec msg.sender.
///         Copier une transaction en attente ne sert plus a rien :
///           - copier engager() enregistre une empreinte qui contient l'adresse
///             du joueur honnete, inutilisable par le copieur ;
///           - copier reveler() echoue, car le copieur n'a pas d'engagement
///             correspondant, et il est trop tard pour en creer un (delai).
contract QuizSecurise {
    /// @notice Delai minimal entre l'engagement et la revelation.
    uint256 public constant DELAI_REVELATION = 1 minutes;

    bytes32 public immutable empreinteReponse; // keccak256 de la bonne reponse
    address public gagnant;                    // adresse zero tant que personne n'a gagne

    struct Engagement {
        bytes32 empreinte; // keccak256(abi.encode(reponse, secret, joueur))
        uint256 date;      // horodatage du bloc de l'engagement
    }

    mapping(address => Engagement) public engagements;

    event Engage(address indexed joueur, bytes32 empreinte);
    event Victoire(address indexed gagnant, uint256 recompense);

    /// @param _empreinteReponse keccak256 de la reponse attendue.
    constructor(bytes32 _empreinteReponse) payable {
        require(msg.value > 0, "Recompense nulle");
        empreinteReponse = _empreinteReponse;
    }

    /// @notice Calcule l'empreinte a engager (fonction d'aide, a appeler hors chaine
    ///         en lecture seule : un appel en lecture n'est pas diffuse sur le reseau).
    function calculerEngagement(
        string calldata reponse,
        bytes32 secret,
        address joueur
    ) public pure returns (bytes32) {
        // abi.encode (et non encodePacked) : pas d'ambiguite entre champs de taille variable.
        return keccak256(abi.encode(reponse, secret, joueur));
    }

    /// @notice Phase 1 : enregistre l'empreinte de la reponse de l'appelant.
    /// @dev Un nouvel engagement remplace l'ancien et relance le delai.
    function engager(bytes32 empreinte) external {
        require(gagnant == address(0), "Quiz termine");
        engagements[msg.sender] = Engagement(empreinte, block.timestamp);
        emit Engage(msg.sender, empreinte);
    }

    /// @notice Phase 2 : revele la reponse et le secret engages.
    /// @dev CORRECTION : l'empreinte est recalculee avec msg.sender. Un copieur qui
    ///      rejoue cette transaction depuis son propre compte obtient une autre
    ///      empreinte, qui ne correspond a aucun de ses engagements.
    function reveler(string calldata reponse, bytes32 secret) external {
        require(gagnant == address(0), "Quiz termine");

        Engagement memory e = engagements[msg.sender];
        require(e.date != 0, "Aucun engagement");
        require(block.timestamp >= e.date + DELAI_REVELATION, "Revelation trop tot");
        require(calculerEngagement(reponse, secret, msg.sender) == e.empreinte, "Engagement invalide");
        require(keccak256(bytes(reponse)) == empreinteReponse, "Mauvaise reponse");

        // Effets avant l'interaction (Checks-Effects-Interactions).
        gagnant = msg.sender;
        delete engagements[msg.sender];
        uint256 recompense = address(this).balance;
        emit Victoire(msg.sender, recompense);

        (bool ok, ) = msg.sender.call{value: recompense}("");
        require(ok, "Echec envoi");
    }
}
