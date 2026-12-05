// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {ReentrancyGuard} from "@openzeppelin/contracts/utils/ReentrancyGuard.sol";

/// @title Enchere "roi de la colline" securisee - correction du deni de service
/// @notice Meme jeu que EnchereVulnerable, mais avec des remboursements "pull" :
///         au lieu d'envoyer les ethers a l'ancien meneur pendant encherir(),
///         le contrat les inscrit dans `remboursements`. Chaque utilisateur
///         retire ensuite lui-meme ses fonds avec retirerRemboursement().
///         Un destinataire qui refuse les ethers ne bloque plus que lui-meme.
contract EnchereSecurisee is ReentrancyGuard {
    address public meneur;          // encherisseur actuellement en tete
    uint256 public meilleureOffre;  // montant de son offre, en wei

    /// @notice Montant que chaque ancien meneur peut retirer.
    mapping(address => uint256) public remboursements;

    event NouvelleOffre(address indexed meneur, uint256 montant);
    event Remboursement(address indexed beneficiaire, uint256 montant);

    /// @notice Propose une offre strictement superieure a la meilleure offre.
    /// @dev CORRECTION : aucun appel externe. L'ancienne offre est simplement
    ///      creditee a l'ancien meneur ; rien de ce qu'il fait ne peut faire
    ///      echouer cette fonction.
    function encherir() external payable {
        require(msg.value > meilleureOffre, "Offre trop basse");

        if (meneur != address(0)) {
            remboursements[meneur] += meilleureOffre;
        }

        meneur = msg.sender;
        meilleureOffre = msg.value;
        emit NouvelleOffre(msg.sender, msg.value);
    }

    /// @notice Retire les fonds rembourses a l'appelant.
    /// @dev Checks-Effects-Interactions + nonReentrant (ReentrancyGuard d'OpenZeppelin).
    ///      Si l'envoi echoue, seule la transaction de l'appelant est annulee :
    ///      les autres utilisateurs et l'enchere ne sont pas affectes.
    function retirerRemboursement() external nonReentrant {
        uint256 montant = remboursements[msg.sender];
        require(montant > 0, "Rien a retirer");

        remboursements[msg.sender] = 0;
        emit Remboursement(msg.sender, montant);

        (bool ok, ) = msg.sender.call{value: montant}("");
        require(ok, "Echec envoi");
    }
}
