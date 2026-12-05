// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {Finding, ModuleAuditBase} from "./AuditModules.sol";
import {ActeurAudit} from "./ActeurAudit.sol";
import {EnchereVulnerable} from "../vulnerable/EnchereVulnerable.sol";
import {EnchereSecurisee} from "../fixed/EnchereSecurisee.sol";
import {AttaquantBlocage} from "../attackers/AttaquantBlocage.sol";

/// @title Module d'audit n°6 : deni de service par appel externe en echec (SWC-113) - usage pedagogique uniquement
/// @notice Rejoue le scenario de test/06-deni-de-service.test.js.
/// @dev Alice, Bob et Carole sont des ActeurAudit (adresses distinctes). Le module
///      deploie le contrat bloqueur : il en est le proprietaire, seul autorise a
///      encherir par son intermediaire.
///
///      Fonds immobilises (fictifs) : par construction, l'offre du bloqueur reste
///      dans l'enchere vulnerable (2 ETH), et l'enchere corrigee garde l'offre de
///      Carole, meneuse (4 ETH), ainsi que le credit du bloqueur, qui refuse les
///      ethers (2 ETH). Ces 8 ETH ne sont pas restitues : c'est la preuve meme
///      du scenario.
contract ModuleDeniDeService is ModuleAuditBase {
    uint256 public constant OFFRE_ALICE = 1 ether;
    uint256 public constant OFFRE_BLOQUEUR = 2 ether;
    uint256 public constant OFFRE_BOB = 3 ether;
    uint256 public constant OFFRE_CAROLE_VULNERABLE = 10 ether; // offre largement superieure, refusee quand meme
    uint256 public constant OFFRE_CAROLE_CORRIGE = 4 ether;

    function fondsRequis() external pure returns (uint256) {
        // Montant maximal engage au meme moment dans la phase vulnerable.
        return OFFRE_ALICE + OFFRE_BLOQUEUR + OFFRE_CAROLE_VULNERABLE;
    }

    function run() external payable returns (Finding memory f) {
        require(
            msg.value >= OFFRE_ALICE + OFFRE_BLOQUEUR + OFFRE_CAROLE_VULNERABLE,
            "Fonds insuffisants"
        );
        ActeurAudit alice = new ActeurAudit();
        ActeurAudit bob = new ActeurAudit();
        ActeurAudit carole = new ActeurAudit();

        (bool exploit, address vulnerable) = _auditerVulnerable(alice, bob, carole);
        (bool bloque, address corrige) = _auditerCorrige(alice, bob, carole);

        f = Finding({
            id: 6,
            title: "Deni de service par appel externe en echec (SWC-113)",
            severity: "Elevee",
            location: "contracts/vulnerable/EnchereVulnerable.sol : encherir()",
            rootCause: "Le remboursement de l'ancien meneur doit reussir : un contrat qui refuse les ethers devient meneur et bloque toute nouvelle offre.",
            fix: "Remboursements pull : l'ancienne offre est creditee et chacun retire ses fonds (EnchereSecurisee, ReentrancyGuard d'OpenZeppelin).",
            exploitSucceeded: exploit,
            fixBlocksExploit: bloque,
            vulnerableAddr: vulnerable,
            fixedAddr: corrige
        });

        alice.rendre();
        bob.rendre();
        carole.rendre();
        _rendreFonds();
    }

    /// @dev Faille confirmee si, une fois le bloqueur meneur, les offres de Bob et
    ///      de Carole sont rejetees ("Remboursement impossible").
    function _auditerVulnerable(ActeurAudit alice, ActeurAudit bob, ActeurAudit carole)
        internal
        returns (bool exploit, address adresse)
    {
        EnchereVulnerable enchere = new EnchereVulnerable();
        AttaquantBlocage bloqueur = new AttaquantBlocage(address(enchere));
        bytes memory offre = abi.encodeCall(EnchereVulnerable.encherir, ());

        alice.appeler{value: OFFRE_ALICE}(address(enchere), offre);
        bloqueur.encherir{value: OFFRE_BLOQUEUR}();

        bool bobBloque = _offreRefusee(bob, address(enchere), OFFRE_BOB, "Remboursement impossible");
        bool caroleBloquee = _offreRefusee(carole, address(enchere), OFFRE_CAROLE_VULNERABLE, "Remboursement impossible");

        exploit =
            bobBloque &&
            caroleBloquee &&
            enchere.meneur() == address(bloqueur) &&
            enchere.meilleureOffre() == OFFRE_BLOQUEUR;
        adresse = address(enchere);
    }

    /// @dev Correction validee si les offres continuent malgre le bloqueur, si les
    ///      encherisseurs depasses retirent leurs fonds, et si le bloqueur ne
    ///      bloque que lui-meme.
    function _auditerCorrige(ActeurAudit alice, ActeurAudit bob, ActeurAudit carole)
        internal
        returns (bool bloque, address adresse)
    {
        EnchereSecurisee enchere = new EnchereSecurisee();
        AttaquantBlocage bloqueur = new AttaquantBlocage(address(enchere));
        bytes memory offre = abi.encodeCall(EnchereSecurisee.encherir, ());
        bytes memory retrait = abi.encodeCall(EnchereSecurisee.retirerRemboursement, ());

        alice.appeler{value: OFFRE_ALICE}(address(enchere), offre);
        bloqueur.encherir{value: OFFRE_BLOQUEUR}();

        // Les nouvelles offres passent malgre le bloqueur.
        try bob.appeler{value: OFFRE_BOB}(address(enchere), offre) {} catch {
            return (false, address(enchere));
        }
        try carole.appeler{value: OFFRE_CAROLE_CORRIGE}(address(enchere), offre) {} catch {
            return (false, address(enchere));
        }

        // Les encherisseurs depasses recuperent leurs fonds.
        uint256 aliceAvant = address(alice).balance;
        uint256 bobAvant = address(bob).balance;
        alice.appeler(address(enchere), retrait);
        bob.appeler(address(enchere), retrait);

        // Le bloqueur ne peut pas recevoir son credit : il ne bloque que lui-meme.
        bool bloqueurPenalise;
        try bloqueur.retirerRemboursement() {
            bloqueurPenalise = false;
        } catch Error(string memory raison) {
            bloqueurPenalise = _memeTexte(raison, "Echec envoi");
        } catch {
            bloqueurPenalise = false;
        }

        bloque =
            enchere.meneur() == address(carole) &&
            address(alice).balance == aliceAvant + OFFRE_ALICE &&
            address(bob).balance == bobAvant + OFFRE_BOB &&
            bloqueurPenalise &&
            enchere.remboursements(address(bloqueur)) == OFFRE_BLOQUEUR;
        adresse = address(enchere);
    }

    /// @dev Vrai si l'offre de `acteur` est rejetee avec exactement le message `attendu`.
    function _offreRefusee(ActeurAudit acteur, address enchere, uint256 montant, string memory attendu)
        internal
        returns (bool)
    {
        try acteur.appeler{value: montant}(enchere, abi.encodeCall(EnchereVulnerable.encherir, ())) {
            return false;
        } catch Error(string memory raison) {
            return _memeTexte(raison, attendu);
        } catch {
            return false;
        }
    }
}
