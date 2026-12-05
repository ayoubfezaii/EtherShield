// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {Finding, IAuditModule} from "./AuditModules.sol";
import {ReentrancyGuard} from "@openzeppelin/contracts/utils/ReentrancyGuard.sol";
import {Strings} from "@openzeppelin/contracts/utils/Strings.sol";

/// @title Auditeur on-chain EtherShield - usage pedagogique uniquement (reseau local)
/// @notice Execute chaque module d'audit, stocke les constats (Finding) on-chain,
///         emet un evenement par constat et rend un rapport texte en francais.
/// @dev L'auditeur ne decouvre rien : il REJOUE des scenarios connus. Pour chaque
///      vulnerabilite, il confirme que l'attaque reussit sur la version vulnerable
///      et echoue sur la version corrigee.
contract EtherShieldAuditor is ReentrancyGuard {
    IAuditModule[] private modules;
    Finding[] private rapport;

    event FindingReported(
        uint256 indexed id,
        string title,
        string severity,
        bool exploitSucceeded,
        bool fixBlocksExploit,
        address vulnerableAddr,
        address fixedAddr
    );
    event AuditTermine(address indexed appelant, uint256 fondsRecus, uint256 fondsRendus);

    /// @param adressesModules modules d'audit, dans l'ordre du rapport.
    constructor(address[] memory adressesModules) {
        require(adressesModules.length > 0, "Aucun module");
        for (uint256 i = 0; i < adressesModules.length; i++) {
            require(adressesModules[i] != address(0), "Adresse zero interdite");
            modules.push(IAuditModule(adressesModules[i]));
        }
    }

    /// @notice Les modules restituent leur ETH fictif a l'auditeur.
    receive() external payable {}

    /// @notice ETH fictif a joindre a runFullAudit() (somme des besoins des modules).
    function fondsRequis() public view returns (uint256 total) {
        for (uint256 i = 0; i < modules.length; i++) {
            total += modules[i].fondsRequis();
        }
    }

    /// @notice Nombre de modules enregistres.
    function nombreModules() external view returns (uint256) {
        return modules.length;
    }

    /// @notice Lance l'audit complet (une seule fois) puis rend l'ETH restant a l'appelant.
    /// @dev Un module qui revert fait echouer tout l'audit : c'est voulu, car cela
    ///      signale un probleme de configuration (module non prepare, fonds
    ///      insuffisants...), pas une faille. Les attaques bloquees, elles, sont
    ///      capturees par try/catch DANS les modules et deviennent des constats.
    function runFullAudit() external payable nonReentrant {
        require(rapport.length == 0, "Audit deja effectue");
        require(msg.value >= fondsRequis(), "Fonds fictifs insuffisants");

        for (uint256 i = 0; i < modules.length; i++) {
            uint256 montant = modules[i].fondsRequis();
            Finding memory f = modules[i].run{value: montant}();
            rapport.push(f);
            emit FindingReported(
                f.id,
                f.title,
                f.severity,
                f.exploitSucceeded,
                f.fixBlocksExploit,
                f.vulnerableAddr,
                f.fixedAddr
            );
        }

        // Restitution : ce que l'appelant a envoye, plus ce que les modules ont
        // recupere, moins ce qui reste immobilise dans les contrats audites.
        uint256 rendu = address(this).balance;
        emit AuditTermine(msg.sender, msg.value, rendu);
        (bool ok, ) = msg.sender.call{value: rendu}("");
        require(ok, "Restitution impossible");
    }

    /// @notice Tous les constats stockes.
    function getReport() external view returns (Finding[] memory) {
        return rapport;
    }

    /// @notice Synthese : nombre de constats, failles confirmees, corrections validees.
    function summary() public view returns (uint256 total, uint256 confirmed, uint256 fixed_) {
        total = rapport.length;
        for (uint256 i = 0; i < rapport.length; i++) {
            if (rapport[i].exploitSucceeded) confirmed++;
            if (rapport[i].fixBlocksExploit) fixed_++;
        }
    }

    /// @notice Rapport lisible en francais (texte brut, sans accents).
    function renderReport() external view returns (string memory texte) {
        if (rapport.length == 0) {
            return "Aucun audit effectue : appeler runFullAudit().";
        }
        texte = "=== Rapport d'audit on-chain EtherShield ===\n";
        for (uint256 i = 0; i < rapport.length; i++) {
            texte = string.concat(texte, "\n", _constat(rapport[i]));
        }
        (uint256 total, uint256 confirmed, uint256 fixed_) = summary();
        texte = string.concat(
            texte,
            "\nSynthese : ",
            Strings.toString(total),
            " failles auditees, ",
            Strings.toString(confirmed),
            " confirmees sur les versions vulnerables, ",
            Strings.toString(fixed_),
            " corrections validees.\n"
        );
    }

    /// @dev Bloc de texte d'un constat (decoupe en deux pour limiter la pile).
    function _constat(Finding storage f) internal view returns (string memory) {
        string memory entete = string.concat(
            "[Faille ", Strings.toString(f.id), "] ", f.title, "\n",
            "  Severite      : ", f.severity, "\n",
            "  Emplacement   : ", f.location, "\n",
            "  Cause racine  : ", f.rootCause, "\n",
            "  Correction    : ", f.fix, "\n"
        );
        string memory resultat = string.concat(
            "  Version vulnerable : ",
            f.exploitSucceeded ? "attaque REUSSIE -> faille confirmee" : "attaque ECHOUEE -> faille NON confirmee",
            " (", Strings.toHexString(f.vulnerableAddr), ")\n",
            "  Version corrigee   : ",
            f.fixBlocksExploit ? "attaque BLOQUEE -> correction validee" : "attaque NON bloquee -> correction NON validee",
            " (", Strings.toHexString(f.fixedAddr), ")\n"
        );
        return string.concat(entete, resultat);
    }
}
