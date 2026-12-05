// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

/// @title Enchere "roi de la colline" vulnerable (deni de service) - usage pedagogique uniquement
/// @notice NE JAMAIS deployer ce contrat sur un reseau public : un seul
///         encherisseur malveillant peut bloquer definitivement l'enchere (SWC-113,
///         deni de service par appel externe en echec).
/// @dev Chaque nouvelle offre doit depasser la meilleure offre. Le contrat
///      rembourse immediatement l'ancien meneur ("push payment").
contract EnchereVulnerable {
    address public meneur;          // encherisseur actuellement en tete
    uint256 public meilleureOffre;  // montant de son offre, en wei

    event NouvelleOffre(address indexed meneur, uint256 montant);

    /// @notice Propose une offre strictement superieure a la meilleure offre.
    /// @dev FAILLE : le remboursement de l'ancien meneur est un appel externe dont
    ///      le succes est OBLIGATOIRE (require). Si l'ancien meneur est un contrat
    ///      qui refuse les ethers (receive() qui echoue, ou pas de receive()),
    ///      le remboursement echoue, donc TOUTE nouvelle offre echoue :
    ///      ce contrat reste meneur pour toujours.
    function encherir() external payable {
        require(msg.value > meilleureOffre, "Offre trop basse");

        address ancienMeneur = meneur;
        uint256 ancienneOffre = meilleureOffre;

        meneur = msg.sender;
        meilleureOffre = msg.value;
        emit NouvelleOffre(msg.sender, msg.value);

        if (ancienMeneur != address(0)) {
            // Le sort de l'enchere depend du bon vouloir de l'ancien meneur.
            (bool ok, ) = ancienMeneur.call{value: ancienneOffre}("");
            require(ok, "Remboursement impossible");
        }
    }
}
