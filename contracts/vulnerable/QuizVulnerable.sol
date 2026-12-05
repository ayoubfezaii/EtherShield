// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

/// @title Quiz vulnerable (front-running) - usage pedagogique uniquement
/// @notice NE JAMAIS deployer ce contrat sur un reseau public : la reponse
///         gagnante est lisible dans la transaction en attente (SWC-114,
///         dependance a l'ordre des transactions).
/// @dev Le createur depose une recompense et publie l'empreinte keccak256 de la
///      reponse. Le premier compte qui envoie la bonne reponse gagne la recompense.
contract QuizVulnerable {
    bytes32 public immutable empreinteReponse; // keccak256 de la bonne reponse
    address public gagnant;                    // adresse zero tant que personne n'a gagne

    event Victoire(address indexed gagnant, uint256 recompense);

    /// @param _empreinteReponse keccak256 de la reponse attendue.
    /// @dev La recompense est envoyee avec le deploiement.
    constructor(bytes32 _empreinteReponse) payable {
        require(msg.value > 0, "Recompense nulle");
        empreinteReponse = _empreinteReponse;
    }

    /// @notice Propose une reponse. Si elle est correcte, l'appelant gagne la recompense.
    /// @dev FAILLE : `reponse` est envoyee EN CLAIR dans les donnees de la
    ///      transaction. Avant d'etre minee, une transaction attend dans la file
    ///      publique (mempool), visible par tous. Un observateur peut :
    ///        1. lire la reponse dans la transaction du joueur honnete ;
    ///        2. envoyer la meme reponse avec un pourboire (priority fee) plus eleve ;
    ///        3. etre place AVANT le joueur honnete dans le bloc, et gagner.
    ///      Le contrat ne peut pas distinguer l'auteur de la reponse de son copieur.
    function repondre(string calldata reponse) external {
        require(gagnant == address(0), "Quiz termine");
        require(keccak256(bytes(reponse)) == empreinteReponse, "Mauvaise reponse");

        gagnant = msg.sender;
        uint256 recompense = address(this).balance;
        emit Victoire(msg.sender, recompense);

        (bool ok, ) = msg.sender.call{value: recompense}("");
        require(ok, "Echec envoi");
    }
}
