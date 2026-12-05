// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

/// @title Acteur d'audit - usage pedagogique uniquement
/// @notice Contrat auxiliaire qui joue le role d'un utilisateur distinct (attaquant,
///         joueur honnete, copieur, encherisseur...) pendant un audit on-chain.
/// @dev Pourquoi ce contrat ? Dans une seule transaction, un module ne dispose
///      que d'une seule adresse : la sienne. Or les scenarios ont besoin de
///      plusieurs participants differents (msg.sender differents). Chaque acteur
///      est une adresse distincte, pilotee uniquement par le module qui l'a cree.
contract ActeurAudit {
    address public immutable maitre; // module qui pilote cet acteur

    constructor() {
        maitre = msg.sender;
    }

    modifier seulMaitre() {
        require(msg.sender == maitre, "Pas le maitre");
        _;
    }

    /// @notice Appelle `cible` avec `donnees` (et l'ETH joint) au nom de cet acteur.
    /// @dev En cas d'echec, l'erreur d'origine est relancee telle quelle : le module
    ///      peut ainsi la capturer avec try/catch et lire son message.
    function appeler(address cible, bytes calldata donnees)
        external
        payable
        seulMaitre
        returns (bytes memory)
    {
        (bool ok, bytes memory retour) = cible.call{value: msg.value}(donnees);
        if (!ok) {
            assembly {
                revert(add(retour, 32), mload(retour))
            }
        }
        return retour;
    }

    /// @notice Renvoie au module tout l'ETH detenu par cet acteur.
    function rendre() external seulMaitre {
        (bool ok, ) = maitre.call{value: address(this).balance}("");
        require(ok, "Restitution impossible");
    }

    /// @dev Un acteur accepte les ethers (remboursements, recompenses, butin).
    receive() external payable {}
}
