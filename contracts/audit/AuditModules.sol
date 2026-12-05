// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

/// @notice Constat d'audit produit par un module, puis stocke on-chain par l'auditeur.
/// @dev Un constat = une vulnerabilite rejouee deux fois : sur le contrat vulnerable
///      (on attend que l'attaque REUSSISSE) et sur le contrat corrige (on attend
///      qu'elle ECHOUE, et que l'usage legitime fonctionne toujours).
struct Finding {
    uint256 id;               // numero de la vulnerabilite (1 a 6)
    string title;             // intitule et reference SWC
    string severity;          // Critique, Elevee, Moyenne ou Faible
    string location;          // fichier et fonction en cause
    string rootCause;         // cause racine, en une phrase
    string fix;               // correction appliquee, en une phrase
    bool exploitSucceeded;    // vrai : l'attaque a reussi sur la version vulnerable (faille confirmee)
    bool fixBlocksExploit;    // vrai : la meme attaque a echoue sur la version corrigee (correction validee)
    address vulnerableAddr;   // contrat vulnerable audite
    address fixedAddr;        // contrat corrige audite
}

/// @notice Interface commune a tous les modules d'audit.
interface IAuditModule {
    /// @notice Rejoue le scenario d'attaque sur les deux versions et renvoie le constat.
    /// @dev Le module doit renvoyer a l'appelant tout l'ETH fictif qui lui reste.
    function run() external payable returns (Finding memory);

    /// @notice ETH fictif que l'auditeur doit envoyer a run() (0 si le module n'en a pas besoin).
    function fondsRequis() external view returns (uint256);
}

/// @title Base commune des modules d'audit - usage pedagogique uniquement
/// @dev Regroupe ce que tous les modules partagent : reception d'ETH, restitution
///      des fonds a l'appelant et comparaison des messages d'erreur captures par
///      try/catch.
abstract contract ModuleAuditBase is IAuditModule {
    /// @dev Les modules recoivent de l'ETH des contrats audites : retraits,
    ///      butin d'une attaque, remboursements, recompenses...
    receive() external payable {}

    /// @dev Renvoie a l'appelant (l'auditeur) tout l'ETH restant dans le module.
    function _rendreFonds() internal {
        uint256 solde = address(this).balance;
        if (solde > 0) {
            (bool ok, ) = msg.sender.call{value: solde}("");
            require(ok, "Restitution impossible");
        }
    }

    /// @dev Compare deux chaines (Solidity ne sait pas comparer des `string` directement).
    function _memeTexte(string memory a, string memory b) internal pure returns (bool) {
        return keccak256(bytes(a)) == keccak256(bytes(b));
    }
}
