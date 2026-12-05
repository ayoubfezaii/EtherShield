// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {ECDSA} from "@openzeppelin/contracts/utils/cryptography/ECDSA.sol";
import {MessageHashUtils} from "@openzeppelin/contracts/utils/cryptography/MessageHashUtils.sol";

/// @title Tresorerie vulnerable (rejeu de signature) - usage pedagogique uniquement
/// @notice NE JAMAIS deployer ce contrat sur un reseau public : il accepte
///         volontairement plusieurs fois la meme signature (SWC-121) et ses
///         signatures sont valables sur n'importe quelle instance du contrat.
/// @dev Principe : le proprietaire signe hors chaine une autorisation
///      "payer `montant` wei a `destinataire`". N'importe qui peut ensuite
///      soumettre cette autorisation : le proprietaire n'a pas besoin de payer
///      le gaz de la transaction (paiement "meta-transaction").
contract TresorerieVulnerable {
    address public immutable proprietaire;

    event Depot(address indexed deposant, uint256 montant);
    event Paiement(address indexed destinataire, uint256 montant);

    constructor() {
        proprietaire = msg.sender;
    }

    /// @notice Alimente la tresorerie.
    function deposer() external payable {
        require(msg.value > 0, "Montant nul");
        emit Depot(msg.sender, msg.value);
    }

    /// @notice Execute un paiement autorise par une signature du proprietaire.
    /// @dev FAILLE n°1 (rejeu sur le meme contrat) : rien ne memorise qu'une
    ///      signature a deja servi. Le message signe ne contient ni nonce ni
    ///      identifiant unique : la meme signature reste valable indefiniment.
    ///
    ///      FAILLE n°2 (rejeu sur une autre instance) : le message signe ne
    ///      contient ni l'adresse de ce contrat ni le chainId. Une signature
    ///      destinee a cette tresorerie est donc aussi valable sur toute autre
    ///      tresorerie du meme proprietaire (et sur une autre chaine).
    ///
    ///      FAILLE n°3 (pas d'expiration) : une autorisation oubliee ou revoquee
    ///      oralement reste utilisable pour toujours.
    ///
    ///      Remarque : ECDSA d'OpenZeppelin verifie correctement la signature
    ///      (et refuse les signatures malleables), mais une signature valide
    ///      n'est pas pour autant une signature a usage unique.
    function executerPaiement(
        address payable destinataire,
        uint256 montant,
        bytes calldata signature
    ) external {
        // Message signe : seulement (destinataire, montant). Trop pauvre.
        bytes32 empreinte = keccak256(abi.encodePacked(destinataire, montant));
        bytes32 messageSigne = MessageHashUtils.toEthSignedMessageHash(empreinte);

        address signataire = ECDSA.recover(messageSigne, signature);
        require(signataire == proprietaire, "Signature invalide");

        // Aucun etat n'est mis a jour : la signature pourra resservir.
        (bool ok, ) = destinataire.call{value: montant}("");
        require(ok, "Echec envoi");
        emit Paiement(destinataire, montant);
    }
}
