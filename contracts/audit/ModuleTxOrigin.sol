// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {Finding, ModuleAuditBase} from "./AuditModules.sol";
import {PortefeuilleVulnerable} from "../vulnerable/PortefeuilleVulnerable.sol";
import {PortefeuilleSecurise} from "../fixed/PortefeuilleSecurise.sol";
import {AttaquantPhishing} from "../attackers/AttaquantPhishing.sol";

/// @title Module d'audit n°3 : authentification par tx.origin (SWC-115) - usage pedagogique uniquement
/// @notice Rejoue le scenario de test/03-tx-origin.test.js : le proprietaire d'un
///         portefeuille signe une transaction vers un contrat d'apparence anodine.
/// @dev CHOIX DE CONCEPTION. Le portefeuille vulnerable compare tx.origin a son
///      proprietaire, fixe au deploiement (proprietaire = msg.sender du deploiement).
///      Pendant l'audit, tx.origin est le compte externe (EOA) qui appelle
///      runFullAudit(). Si ce module deployait lui-meme les portefeuilles, leur
///      proprietaire serait le module, qui ne peut jamais etre tx.origin (un contrat
///      ne signe pas de transaction) : l'attaque echouerait sur les DEUX versions
///      et l'audit ne prouverait rien.
///
///      Les portefeuilles sont donc deployes et finances HORS CHAINE par ce meme EOA
///      (script scripts/audit-onchain.js), et leurs adresses sont donnees au module.
///      Le scenario devient alors fidele a la realite : l'EOA proprietaire signe
///      une transaction (runFullAudit) qui finit par appeler le contrat piege,
///      exactement comme une victime d'hameconnage.
///
///      Le module deploie les contrats pieges : il en est "l'attaquant", le butin
///      lui revient, puis il est rendu a l'EOA avec le reste des fonds.
contract ModuleTxOrigin is ModuleAuditBase {
    PortefeuilleVulnerable public immutable portefeuilleVulnerable;
    PortefeuilleSecurise public immutable portefeuilleSecurise;

    constructor(address payable vulnerable, address payable corrige) {
        portefeuilleVulnerable = PortefeuilleVulnerable(vulnerable);
        portefeuilleSecurise = PortefeuilleSecurise(corrige);
    }

    /// @dev Aucun ETH requis : les portefeuilles sont deja finances par l'EOA.
    function fondsRequis() external pure returns (uint256) {
        return 0;
    }

    function run() external payable returns (Finding memory f) {
        // Garde-fou : sans cette condition, le scenario n'aurait pas de sens.
        require(
            portefeuilleVulnerable.proprietaire() == tx.origin &&
                portefeuilleSecurise.proprietaire() == tx.origin,
            "Portefeuilles non detenus par tx.origin"
        );
        require(
            address(portefeuilleVulnerable).balance > 0 && address(portefeuilleSecurise).balance > 0,
            "Portefeuilles non finances"
        );

        f = Finding({
            id: 3,
            title: "Authentification par tx.origin (SWC-115)",
            severity: "Elevee",
            location: "contracts/vulnerable/PortefeuilleVulnerable.sol : transferer()",
            rootCause: "tx.origin designe le signataire de la transaction et non l'appelant direct : un contrat piege appele par le proprietaire peut vider le portefeuille.",
            fix: "Authentification par msg.sender, proprietaire immutable (PortefeuilleSecurise).",
            exploitSucceeded: _auditerVulnerable(),
            fixBlocksExploit: _auditerCorrige(),
            vulnerableAddr: address(portefeuilleVulnerable),
            fixedAddr: address(portefeuilleSecurise)
        });

        _rendreFonds();
    }

    /// @dev Faille confirmee si le contrat piege vide le portefeuille vulnerable.
    function _auditerVulnerable() internal returns (bool) {
        uint256 solde = address(portefeuilleVulnerable).balance;
        AttaquantPhishing piege = new AttaquantPhishing(address(portefeuilleVulnerable));
        uint256 avant = address(this).balance;

        try piege.reclamerRecompense() {
            return
                address(portefeuilleVulnerable).balance == 0 &&
                address(this).balance == avant + solde;
        } catch {
            return false;
        }
    }

    /// @dev Correction validee si le meme appel est rejete et si les fonds restent en place.
    function _auditerCorrige() internal returns (bool) {
        uint256 solde = address(portefeuilleSecurise).balance;
        AttaquantPhishing piege = new AttaquantPhishing(address(portefeuilleSecurise));

        try piege.reclamerRecompense() {
            return false;
        } catch Error(string memory raison) {
            return
                _memeTexte(raison, "Pas le proprietaire") &&
                address(portefeuilleSecurise).balance == solde;
        } catch {
            return false;
        }
    }
}
