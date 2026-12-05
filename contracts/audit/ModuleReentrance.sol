// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {Finding, ModuleAuditBase} from "./AuditModules.sol";
import {BanqueVulnerable} from "../vulnerable/BanqueVulnerable.sol";
import {BanqueSecurisee} from "../fixed/BanqueSecurisee.sol";
import {AttaquantReentrance} from "../attackers/AttaquantReentrance.sol";

/// @title Module d'audit n°1 : reentrance (SWC-107) - usage pedagogique uniquement
/// @notice Rejoue le scenario de test/01-reentrance.test.js : 5 ETH de clients dans
///         la banque, attaque avec une mise de 1 ETH.
/// @dev Le module joue lui-meme le role des clients honnetes (il depose les 5 ETH)
///      et il est le proprietaire du contrat d'attaque (il le deploie) : le butin
///      lui revient, ce qui permet de restituer tout l'ETH fictif a la fin.
contract ModuleReentrance is ModuleAuditBase {
    uint256 public constant DEPOTS_CLIENTS = 5 ether;
    uint256 public constant MISE = 1 ether;

    function fondsRequis() external pure returns (uint256) {
        return DEPOTS_CLIENTS + MISE;
    }

    function run() external payable returns (Finding memory f) {
        require(msg.value >= DEPOTS_CLIENTS + MISE, "Fonds insuffisants");

        (bool exploit, address vulnerable) = _auditerVulnerable();
        (bool bloque, address corrige) = _auditerCorrige();

        f = Finding({
            id: 1,
            title: "Reentrance (SWC-107)",
            severity: "Critique",
            location: "contracts/vulnerable/BanqueVulnerable.sol : retirer()",
            rootCause: "Envoi des ethers avant la remise a zero du solde : le destinataire rappelle retirer() et est paye plusieurs fois.",
            fix: "Ordre Checks-Effects-Interactions et verrou nonReentrant (BanqueSecurisee).",
            exploitSucceeded: exploit,
            fixBlocksExploit: bloque,
            vulnerableAddr: vulnerable,
            fixedAddr: corrige
        });

        _rendreFonds();
    }

    /// @dev Faille confirmee si la banque est videe et si l'attaquant recupere
    ///      sa mise plus les depots des clients.
    function _auditerVulnerable() internal returns (bool exploit, address adresse) {
        BanqueVulnerable banque = new BanqueVulnerable();
        banque.deposer{value: DEPOTS_CLIENTS}();

        AttaquantReentrance attaquant = new AttaquantReentrance(address(banque));
        try attaquant.attaquer{value: MISE}() {
            exploit =
                address(banque).balance == 0 &&
                address(attaquant).balance == DEPOTS_CLIENTS + MISE &&
                attaquant.nombreReentrees() > 0;
            // Le module pilote l'attaque : il rapatrie le butin (fonds fictifs).
            attaquant.recupererButin();
        } catch {
            exploit = false;
        }
        adresse = address(banque);
    }

    /// @dev Correction validee si l'attaque est annulee, si la banque garde les
    ///      depots, et si un client honnete (le module) peut toujours retirer.
    function _auditerCorrige() internal returns (bool bloque, address adresse) {
        BanqueSecurisee banque = new BanqueSecurisee();
        banque.deposer{value: DEPOTS_CLIENTS}();

        AttaquantReentrance attaquant = new AttaquantReentrance(address(banque));
        try attaquant.attaquer{value: MISE}() {
            bloque = false; // l'attaque n'a pas ete annulee
            attaquant.recupererButin();
        } catch {
            bloque = address(banque).balance == DEPOTS_CLIENTS;
        }

        // Usage legitime : le client recupere exactement son depot.
        uint256 avant = address(this).balance;
        banque.retirer();
        bloque = bloque && address(this).balance == avant + DEPOTS_CLIENTS;
        adresse = address(banque);
    }
}
