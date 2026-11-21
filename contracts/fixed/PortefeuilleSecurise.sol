// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

/// @title Portefeuille securise - correction de l'authentification par tx.origin
/// @notice Meme fonctionnalite que PortefeuilleVulnerable, mais l'appelant est
///         authentifie avec msg.sender.
contract PortefeuilleSecurise {
    // Proprietaire fixe a vie (Slither immutable-states) : la valeur est gravee
    // dans le code du contrat au deploiement. Aucune fonction ne peut donc la
    // modifier, et sa lecture est moins chere qu'une variable de stockage.
    address public immutable proprietaire;

    event Transfert(address indexed destinataire, uint256 montant);

    /// @dev Le portefeuille peut etre alimente des le deploiement.
    constructor() payable {
        proprietaire = msg.sender;
    }

    /// @notice Permet d'alimenter le portefeuille.
    receive() external payable {}

    /// @notice Envoie `montant` wei a `destinataire`. Reserve au proprietaire.
    /// @dev CORRECTION : msg.sender est l'appelant DIRECT de la fonction.
    ///      Si un contrat piege s'intercale entre le proprietaire et le
    ///      portefeuille, msg.sender vaut l'adresse du piege et l'appel est rejete.
    ///      Durcissements issus de l'audit Slither :
    ///        - missing-zero-check : l'adresse zero est refusee comme destinataire,
    ///          sinon les ethers envoyes seraient perdus definitivement ;
    ///        - reentrancy-events : l'evenement est emis AVANT l'appel externe
    ///          (ordre Checks-Effects-Interactions). Si l'envoi echoue, toute la
    ///          transaction est annulee, evenement compris.
    function transferer(address payable destinataire, uint256 montant) external {
        // 1) Verifications
        require(msg.sender == proprietaire, "Pas le proprietaire");
        require(destinataire != address(0), "Adresse zero interdite");

        // 2) Effet : journalisation du transfert
        emit Transfert(destinataire, montant);

        // 3) Interaction : envoi des ethers en dernier
        (bool ok, ) = destinataire.call{value: montant}("");
        require(ok, "Echec envoi");
    }
}
