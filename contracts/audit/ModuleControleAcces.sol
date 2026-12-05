// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {Finding, ModuleAuditBase} from "./AuditModules.sol";
import {ActeurAudit} from "./ActeurAudit.sol";
import {CoffreVulnerable} from "../vulnerable/CoffreVulnerable.sol";
import {CoffreSecurise} from "../fixed/CoffreSecurise.sol";

/// @title Module d'audit n°2 : controle d'acces manquant (SWC-105 / SWC-106) - usage pedagogique uniquement
/// @notice Rejoue le scenario de test/02-controle-acces.test.js : coffre de 10 ETH,
///         un inconnu se nomme proprietaire puis vide le coffre.
/// @dev Le module deploie les coffres : il en est donc le proprietaire legitime.
///      L'inconnu est un ActeurAudit, c'est-a-dire une adresse differente de celle
///      du proprietaire (un module seul n'a qu'une adresse).
contract ModuleControleAcces is ModuleAuditBase {
    uint256 public constant CONTENU_COFFRE = 10 ether;

    function fondsRequis() external pure returns (uint256) {
        return CONTENU_COFFRE;
    }

    function run() external payable returns (Finding memory f) {
        require(msg.value >= CONTENU_COFFRE, "Fonds insuffisants");
        ActeurAudit inconnu = new ActeurAudit();

        (bool exploit, address vulnerable) = _auditerVulnerable(inconnu);
        // L'inconnu rend le butin tout de suite : il sert a alimenter le coffre corrige.
        inconnu.rendre();
        (bool bloque, address corrige) = _auditerCorrige(inconnu);

        f = Finding({
            id: 2,
            title: "Controle d'acces manquant (SWC-105 / SWC-106)",
            severity: "Critique",
            location: "contracts/vulnerable/CoffreVulnerable.sol : changerProprietaire()",
            rootCause: "changerProprietaire() n'a aucune verification de l'appelant : n'importe qui se nomme proprietaire puis appelle retirerTout().",
            fix: "Modificateur seulProprietaire sur toutes les fonctions d'administration (CoffreSecurise).",
            exploitSucceeded: exploit,
            fixBlocksExploit: bloque,
            vulnerableAddr: vulnerable,
            fixedAddr: corrige
        });

        _rendreFonds();
    }

    function _auditerVulnerable(ActeurAudit inconnu) internal returns (bool exploit, address adresse) {
        CoffreVulnerable coffre = new CoffreVulnerable();
        coffre.deposer{value: CONTENU_COFFRE}();

        try inconnu.appeler(address(coffre), abi.encodeCall(CoffreVulnerable.changerProprietaire, (address(inconnu)))) {
            try inconnu.appeler(address(coffre), abi.encodeCall(CoffreVulnerable.retirerTout, ())) {
                exploit =
                    coffre.proprietaire() == address(inconnu) &&
                    address(coffre).balance == 0 &&
                    address(inconnu).balance == CONTENU_COFFRE;
            } catch {
                exploit = false;
            }
        } catch {
            exploit = false;
        }
        adresse = address(coffre);
    }

    function _auditerCorrige(ActeurAudit inconnu) internal returns (bool bloque, address adresse) {
        CoffreSecurise coffre = new CoffreSecurise();
        coffre.deposer{value: CONTENU_COFFRE}();

        bool prisePropriete = true;
        try inconnu.appeler(address(coffre), abi.encodeCall(CoffreSecurise.changerProprietaire, (address(inconnu)))) {
        } catch Error(string memory raison) {
            prisePropriete = !_memeTexte(raison, "Pas le proprietaire");
        } catch {}

        bool vol = true;
        try inconnu.appeler(address(coffre), abi.encodeCall(CoffreSecurise.retirerTout, ())) {
        } catch Error(string memory raison) {
            vol = !_memeTexte(raison, "Pas le proprietaire");
        } catch {}

        bloque =
            !prisePropriete &&
            !vol &&
            coffre.proprietaire() == address(this) &&
            address(coffre).balance == CONTENU_COFFRE;

        // Usage legitime : le proprietaire (le module) peut toujours retirer.
        coffre.retirerTout();
        bloque = bloque && address(coffre).balance == 0;
        adresse = address(coffre);
    }
}
