// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {EIP712} from "@openzeppelin/contracts/utils/cryptography/EIP712.sol";
import {ECDSA} from "@openzeppelin/contracts/utils/cryptography/ECDSA.sol";
import {Nonces} from "@openzeppelin/contracts/utils/Nonces.sol";

/// @title Tresorerie securisee - correction du rejeu de signature
/// @notice Meme fonctionnalite que TresorerieVulnerable, avec trois protections :
///           1. un nonce par signataire (Nonces d'OpenZeppelin) : chaque
///              signature ne sert qu'une seule fois ;
///           2. une date limite (echeance) incluse dans le message signe ;
///           3. la separation de domaine EIP-712 (EIP712 d'OpenZeppelin) : le
///              message signe inclut le nom du contrat, sa version, le chainId
///              et l'adresse de CE contrat.
contract TresorerieSecurisee is EIP712, Nonces {
    /// @dev Type de donnees structurees signe par le proprietaire (EIP-712).
    ///      Le portefeuille du signataire affiche chaque champ en clair.
    bytes32 public constant PAIEMENT_TYPEHASH =
        keccak256("Paiement(address destinataire,uint256 montant,uint256 nonce,uint256 echeance)");

    address public immutable proprietaire;

    event Depot(address indexed deposant, uint256 montant);
    event Paiement(address indexed destinataire, uint256 montant, uint256 nonce);

    /// @dev Nom et version du domaine EIP-712 : ils doivent correspondre
    ///      exactement a ceux utilises par le signataire hors chaine.
    constructor() EIP712("TresorerieSecurisee", "1") {
        proprietaire = msg.sender;
    }

    /// @notice Alimente la tresorerie.
    function deposer() external payable {
        require(msg.value > 0, "Montant nul");
        emit Depot(msg.sender, msg.value);
    }

    /// @notice Execute un paiement autorise par une signature EIP-712 du proprietaire.
    /// @param echeance horodatage (en secondes) au-dela duquel la signature est refusee.
    function executerPaiement(
        address payable destinataire,
        uint256 montant,
        uint256 echeance,
        bytes calldata signature
    ) external {
        // 1) Verifications (Checks)
        require(block.timestamp <= echeance, "Signature expiree");
        require(destinataire != address(0), "Adresse zero interdite");

        // Le nonce attendu est le nonce COURANT du proprietaire. _useNonce le
        // renvoie puis l'incremente : c'est aussi l'effet (etape 2) qui rend
        // la signature inutilisable une seconde fois.
        uint256 nonce = _useNonce(proprietaire);

        // Empreinte EIP-712 : hash(domaine) + hash(structure). Le domaine contient
        // block.chainid et address(this) : une signature pour une autre instance
        // ou une autre chaine donne une autre empreinte, donc un autre signataire.
        bytes32 empreinte = _hashTypedDataV4(
            keccak256(abi.encode(PAIEMENT_TYPEHASH, destinataire, montant, nonce, echeance))
        );
        address signataire = ECDSA.recover(empreinte, signature);
        require(signataire == proprietaire, "Signature invalide");

        // 2) Effet deja applique (nonce consomme) ; evenement avant l'appel externe.
        emit Paiement(destinataire, montant, nonce);

        // 3) Interaction en dernier.
        (bool ok, ) = destinataire.call{value: montant}("");
        require(ok, "Echec envoi");
    }

    /// @notice Separateur de domaine EIP-712 (pratique pour les outils hors chaine).
    function separateurDomaine() external view returns (bytes32) {
        return _domainSeparatorV4();
    }
}
