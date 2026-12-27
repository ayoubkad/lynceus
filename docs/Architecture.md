# Lynceus — Architecture de vérification de sécurité fondée sur les preuves

**Spécification proposée v3.1 · 27 décembre 2026 · Cible initiale v0.1 (P0)**

Lynceus aide le mainteneur d’un dépôt à examiner une alerte sur une révision Git précise. Il distingue un chemin possible, un chemin établi, un impact observé et un correctif vérifié sur une copie. Chaque décision publiable s’accompagne d’un dossier signé que l’on peut contrôler hors ligne. L’alerte d’origine reste visible.

> **Portée.** Cette spécification décrit les garanties attendues. Les tests de qualification déterminent les capacités réellement disponibles sur chaque hôte.

**Lecture rapide** · [Décisions et versions](#versions) · [Modules](#modules) · [Confiance](#confiance) · [Analyse et couverture](#analyse) · [Modèles](#modeles) · [Machine à états](#fsm) · [Sandbox](#sandbox) · [Verdicts](#verdicts) · [Preuves](#preuves) · [Stockage](#stockage) · [CLI et watch](#cli) · [Recette](#recette) · [Traçabilité des 33 exigences](#grille) · [Références](#sources)

<a id="versions"></a>

## 1. Décisions et ordre de livraison

### 1.1 Périmètre et priorités

Le numéro **v3.1** désigne cette révision documentaire. Les versions **v0.1**, **v0.2** et **v1.0** désignent le produit. Les versions des schémas, des analyseurs et des politiques évoluent séparément. La v3 d’origine reste la référence des dossiers déjà signés. La présente révision devient normative pour un déploiement après adoption explicite de sa politique.

| Livraison | Contenu exigé | Critère de sortie |
|---|---|---|
| **v0.1 · P0** | `core-policy`, matrice, ledger WAL, CAS, Ed25519, `core-intel` Python/TypeScript, `core-napi`, `core-sandbox`, `agent-runtime`, `model-transport`, `intake` et CLI `init`, `verify`, `scan-ai`, `verify-bundle`. | Rejouer une décision signée hors ligne, vérifier les échecs et qualifier chaque capacité déclarée au §12. |
| **v0.2** | `watch`, tables de suivi, planification, file de livraison et `notifier`. | Réévaluer un changement de code à fichier de verrouillage inchangé, dédupliquer et vérifier la confidentialité par canal. |
| **v1.0** | Profil `core-rpc`, trois domaines OS, authentification des échanges et contrôles de confinement. | Prouver les interdictions sur chaque OS pris en charge et refuser tout repli implicite. |

**Priorité de réalisation en v0.1.** Commencer par les types, la matrice et ses cas de référence. Ajouter le journal, le scellement et le lecteur indépendant. Relier ensuite l’instantané, les profils d’analyse et le parcours statique complet. Brancher enfin les modèles, la sandbox et les comparaisons. Un composant indisponible ne doit jamais produire une preuve favorable par défaut.

### 1.2 Invariants de décision

1. Un candidat correspond à une cible, un périmètre et une révision figés. Une tentative a au plus un verdict publiable.
2. Rust engage les transitions et les verdicts. Les propositions TypeScript et les réponses de modèles restent des données.
3. Une preuve positive admissible reste disponible avec ses limites. Une absence de preuve ne justifie aucun classement.
4. Les verdicts `DismissedUnreachable` et `DismissedMitigated` restent consultatifs. Aucun changement automatique de sévérité, de suppression, d’exclusion ou d’état de l’alerte.
5. Le dépôt original reste en lecture seule. `ValidatedFix` concerne la copie modifiée et la propriété effectivement testée.
6. Seul `Finalized` autorise une projection du verdict. Une défaillance de publication conserve l’alerte ouverte.

<a id="modules"></a>

## 2. Modules et dépendances

Le cœur hexagonal sépare les calculs déterministes des accès externes. Les contrats appartiennent au cœur. Les adaptateurs implémentent ces contrats et le point de composition les relie au démarrage.

| Emplacement dans le monorepo | Responsabilité | Limite |
|---|---|---|
| `Cargo.toml`, `package.json`, `pnpm-workspace.yaml`, `eslint.config.mjs` | Espace Rust édition 2024, paquets TypeScript et règles de dépendance. | Versions et outils de construction figés pour la qualification. |
| `docs/Architecture.md` | Spécification, décisions et critères de recette. | Aucune affirmation de conformité sans résultats de tests. |
| `crates/core-policy` | Types métier, FSM, budgets, autorisations, couverture, matrice, contrats de preuve et de persistance. | Son moteur de décision pur ne lit ni disque, ni réseau, ni horloge. |
| `crates/core-intel` | Inventaire, index, vues syntaxiques, provenance, graphe, rapport de couverture et contrôle des déclarations MCP. | Produit des faits candidats, jamais de verdict. |
| `crates/core-sandbox` | Adaptateur Docker, contrôles d’isolement, quotas, collecte indépendante et nettoyage. | Seul composant pilotant le daemon Docker. |
| `crates/core-napi` | Façade `napi-rs`, composition locale et conversion des messages. | Aucune règle métier dupliquée dans le pont. |
| `crates/core-rpc` · v1.0 | Transport authentifié des mêmes contrats. | Les autorisations restent chez le superviseur. |
| `packages/cli` | Sélection de la configuration, ouverture de session, commandes et projections vérifiées. | Seule entrée habilitée à demander l’ouverture d’un dépôt. |
| `packages/intake` | Entrées SARIF, OSV, GHSA. Transmet les octets bornés à Rust. | Ne décide ni de la cible ni des permissions réseau. |
| `packages/agent-runtime` | Rôles, validation Zod, propositions d’événements et d’actions typées. | Aucune entrée/sortie directe. |
| `packages/model-transport` | Adaptateurs de protocoles des modèles hébergés ou locaux. | Une autorisation par requête. Aucun accès au dépôt. |
| `packages/notifier` · v0.2 | Livraison par bureau, GitHub Issue ou webhook autorisé. | Reçoit un message déjà construit par Rust. |
| `benchmarks/cve-reachability`, `benchmarks/ai-native`, `benchmarks/adversarial` | Jeux contrôlés de référence sur les verdicts, la couverture et la résistance de Lynceus. | Séparer les résultats attendus des sorties observées. |

### 2.1 Contrats du cœur

| Port ou fonction | Entrée et résultat attendus | Adaptateur initial |
|---|---|---|
| `LedgerStore` | Charger une tentative, ajouter un événement sous condition de séquence, publier une seule fois. | SQLite local en WAL. |
| `ArtifactStore` | Déposer sans écrasement, relire et vérifier une référence de contenu. | CAS local SHA-256. |
| `SealProvider` | Signer une enveloppe autorisée, identifier la clé publique, vérifier la signature. | Ed25519 via bibliothèque maintenue. |
| `DecisionEngine` | Faits admissibles, politique épinglée et état des obligations donnent une décision reproductible. | Fonction pure dans `core-policy`. |
| `PolicyGate` | Rôle, session, action, état et budgets donnent une autorisation bornée ou un refus typé. | Autorité Rust commune aux deux profils. |

Pour éviter une dépendance circulaire, les types partagés et les traits résident dans le domaine Rust. Les adaptateurs locaux de stockage peuvent rester dans des modules séparés de `core-policy` en v0.1. Les variantes PostgreSQL, S3 ou KMS restent des extensions possibles, à qualifier avec les mêmes tests de contrat.

### 2.2 Flux commun aux deux commandes

```mermaid
flowchart TD
    A["verify · alertes importées"] --> C["Admission Rust et instantané figé"]
    B["scan-ai · candidats du modèle de flux"] --> C
    C --> D["Couverture et faits statiques"]
    D --> E{"Enquête nécessaire et autorisée ?"}
    E -->|Non| H["Décision sur la base"]
    E -->|Oui| F["Propositions des rôles et validation Rust"]
    F --> G["Vérification si autorisée"]
    F --> H
    G --> H
    H --> I["Comparaison du correctif si recevable"]
    H --> J["Scellement et publication"]
    I --> J
    J --> K["Projections vérifiées"]
```

La CLI fige la révision avant de produire les candidats. L’admission lie chaque candidat à cet instantané. Le diagramme présente les responsabilités. Les transitions autorisées, y compris les pannes et les reprises, figurent au §6.

<a id="confiance"></a>

## 3. Frontières de confiance

### 3.1 Profils d’exécution

Le dépôt, ses dépendances, les alertes, les descriptions MCP, les réponses des modèles et les sorties du code testé peuvent contenir des données hostiles. L’opérateur fournit une configuration protégée, extérieure au dépôt. L’hôte, le noyau, le superviseur Rust, le contrôleur d’observation, le moteur d’isolation, la politique et la racine de confiance des clés doivent être fiables pour les garanties qui en dépendent.

**Profil local `core-napi`, v0.1.** Rust et TypeScript partagent un processus. Le runtime Node.js et ses dépendances appartiennent au périmètre de confiance. L’injection de dépendances, les tests d’architecture et ESLint `no-restricted-imports` interdisent au paquet agent les accès directs au disque, au réseau, aux variables secrètes, aux processus et à Docker. Ces contrôles de développement ne garantissent aucun confinement OS.

**Profil isolé `core-rpc`, v1.0.** Obligatoire si la compromission du runtime agent fait partie du modèle de menace. En son absence, refuser ce mode dès le démarrage. Aucun basculement implicite vers N-API.

| Domaine OS | Autorisé | Interdit |
|---|---|---|
| `rust-supervisor` | Instantané, index, politique, journal, CAS, signature et pilotage de Docker par `core-sandbox`. | Déléguer les clés, les accès bruts ou la décision au modèle. |
| `ts-agent-runtime` | Canal IPC privé, authentifié, borné et hérité du lanceur. | Accès au dépôt, aux secrets, au journal, à Docker et aux sockets réseau. |
| `trusted-egress-transport` | Protocoles autorisés et secrets propres à la destination. | Accès au dépôt, au signataire, au journal et à Docker. |

Le lanceur vérifie les identités distinctes, les permissions effectives, le canal et les interdictions avec des ressources témoins. Un contrôle absent, incertain ou en échec bloque le démarrage du profil isolé.

### 3.2 Sessions, capacités et provenance

Seule la CLI privilégiée demande `RepoSession.openTrustedRepo(repo_root, revision)`. Rust conserve les chemins réels et fournit des identifiants opaques, dont `OpaqueSymbolId`. Une capacité est liée à la session, au rôle, à la tentative, à la révision, à l’opération et à une limite de lecture. Rust vérifie ces liens à chaque usage et invalide les droits à la fermeture. Le modèle ne fournit ni chemin de fichier, ni commande, ni URL exécutable.

Chaque artefact porte `provenance = {origins[], parent_refs[], transform_id, transform_version}`. Les origines de type `TrustLevel` incluent `UntrustedIntel`, `UntrustedRepo`, `UntrustedSandboxOutput` et `UntrustedModel`. Une transformation conserve l’union des origines. Un fait validé référence les éléments d’origine, la règle de validation, son périmètre et son résultat. La validation d’une propriété n’accorde aucun droit d’exécution au contenu.

### 3.3 Réseau et secrets

1. **Refus par défaut.** Rust résout un identifiant de destination provenant de la configuration opérateur. Il contrôle schéma, hôte, port, adresse effective et méthode. L’import d’un commit correctif exige une origine et un dépôt autorisés ainsi qu’une révision immuable.
2. **Autorisation à usage unique.** Après filtrage, l’autorisation lie `operation`, `destination`, `method`, `session_id`, `payload_digest`, `nonce` et `expires_at`. Le transport vérifie les octets utiles, consomme le droit atomiquement avant l’envoi, puis ajoute les identifiants du fournisseur. Chaque nouvelle tentative ou redirection exige une nouvelle autorisation. Désactiver les redirections, reprises, proxys et changements de fournisseur implicites.
3. **Verrou `--local-only`.** Aucun accès distant, y compris télémétrie, téléchargement d’image, miroir distant, commit correctif distant et notification distante. Seuls les services locaux explicitement approuvés sur boucle locale et les fichiers autorisés sont recevables. Le modèle local doit lui-même respecter cette frontière. Si cette propriété est exigée et invérifiable, désactiver son utilisation. La sandbox reste sans réseau externe dans tous les modes.
4. **Filtrage.** `SecretRedactor` applique motifs connus, détection d’entropie et limites de taille avant tout envoi à un modèle, stockage de preuve, écriture JSONL ou export. Cette détection reste imparfaite. L’envoi de code à un service distant exige une autorisation explicite de la politique. Les clés et secrets d’accès restent hors des données du modèle.
5. **Intégrité après filtrage.** L’arbitrage traite uniquement les éléments publiables déjà filtrés. Si le filtrage retire un élément indispensable, le fait devient indéterminé. Un diff altéré par le filtrage ne peut plus justifier `ValidatedFix`. Les empreintes d’identité des entrées restent distinctes des empreintes des artefacts filtrés.
6. **Rendu.** Les projections Markdown échappent le texte, désactivent le HTML actif, retirent les images distantes et limitent les liens aux destinations approuvées. Les journaux structurés bornent et neutralisent les caractères de contrôle. Les notifications suivent le §11.

<a id="analyse"></a>

## 4. Instantané, parcours et couverture

### 4.1 Identité immuable

La session résout la révision en identifiant de commit complet, puis lit les objets Git sans exécuter les scripts du dépôt. Construire un manifeste ordonné des chemins relatifs, types, modes et empreintes de contenu. Le condensat SHA-256 de ce manifeste canonique donne `base_tree_digest`. L’index et la sandbox utilisent le même instantané matérialisé et contrôlé. Le montage de la sandbox ne contient ni répertoire de contrôle Git ni fichiers privés du poste. Les changements non validés du répertoire de travail restent hors périmètre.

Une archive doit être réconciliée avec les objets Git, car les attributs `export-ignore` et `export-subst` peuvent en modifier le contenu. Ne jamais suivre un lien hors périmètre. Les sous-modules, objets LFS, sources générées ou variantes manquantes créent une lacune tant que leur absence d’influence reste indémontrée. Si l’identité même de l’instantané est incertaine, refuser l’admission.

Une tentative lie `attempt_id`, `candidate_id`, `repo_id`, `repo_revision`, `base_tree_digest`, source, cible ou état de résolution, périmètre et `policy_digest`. Une nouvelle évaluation obtient un autre `attempt_id`. Une entrée invalide avant admission donne une erreur d’import traçable, sans verdict.

### 4.2 Deux parcours, une admission

**Parcours A · `verify`.** Les entrées SARIF 2.1.0, OSV et GHSA sont bornées, validées, normalisées et rattachées à la version de dépendance réellement examinée. Résoudre la cible en trois étapes, sans appel à un modèle sur le parcours statique.

| Étape | Contrôle déterministe | Sortie |
|---|---|---|
| 1. Métadonnées | Vérifier la localisation SARIF ou les indications de fonctions et d’imports propres à la source lorsqu’elles existent. Contrôler la version et l’identité dans l’index. | Cible unique établie, sinon étape 2. |
| 2. Référence de correction | Si autorisée, comparer les informations syntaxiques du changement référencé et de la version installée. Une fonction modifiée est un indice à confirmer. | Correspondance unique et justifiée, sinon étape 3. |
| 3. Incertitude | Consigner absence d’information, divergence, accès refusé ou pluralité de cibles. | `Missing` si aucune cible n’est identifiable, `Ambiguous` en cas d’ambiguïté ou de référence nécessaire inaccessible. |

Seul `Resolved` admet une preuve attribuée à la cible. Les deux autres états conduisent à `NeedsHumanReview`, sans classement automatique. Si plusieurs cibles sont indépendamment établies, ouvrir un candidat par cible. Une référence distante bloquée n’annule pas une résolution déjà établie.

**Parcours B · `scan-ai`.** Le modèle de flux des applications autorisées représente les catégories `UNTRUSTED_SOURCE`, `LLM_CALL`, `RETRIEVER` et `TOOL_SINK`. L’ordre dépend de l’application et certaines catégories peuvent être absentes. Une relation candidate produit un `FindingCandidate`, soumis aux mêmes contrôles d’identité, de périmètre et de couverture. Aucun appel réel à un outil du dépôt n’est requis pour l’inventaire.

**MCP Schema Pinning.** Comparer à une référence approuvée hors du dépôt le SHA-256 de la déclaration canonique complète de l’outil, avec identité du serveur, version de protocole, nom, description, schémas d’entrée et de sortie et annotations utiles. Référence absente, déclaration illisible ou changement non approuvé interdisent l’utilisation et créent un signal à examiner. Une correspondance ne confère aucune permission. Toute mise à jour de référence requiert une décision opérateur distincte.

### 4.3 Profils P0 et cache incrémental

Tree-sitter produit l’arbre syntaxique concret. `core-intel` construit une représentation normalisée pour les références AST. L’analyse sémantique, la résolution, les preuves de faisabilité et la couverture nécessitent leurs propres justifications.

| Profil | Inventaire de référence | Cas à justifier ou à laisser ouverts |
|---|---|---|
| Python | Fichiers, métadonnées du projet, versions verrouillées, modules, points d’entrée déclarés, configuration d’exécution. | Imports dynamiques, décorateurs, callbacks, extensions natives et génération de code. |
| TypeScript | Espaces de travail, manifestes, verrous, projets `tsconfig`, variantes de compilation, exports et points d’entrée déclarés. | Alias, résolution conditionnelle, injection de dépendances, imports dynamiques, code généré et interopérabilité JavaScript. |

Chaque profil versionne ses sources d’inventaire, constructions prises en charge, résumés de dépendances, limites et règles de faisabilité. Les catégories non qualifiées restent indéterminées. Un chemin seulement possible dans un graphe surapproximé ne suffit pas à `ConfirmedReachable`.

**Cache par dépôt.** La clé de syntaxe comprend SHA-256 du fichier, langage, version de grammaire, parseur et requêtes. La clé sémantique ajoute identité du module, chemin logique, configuration, résumés et dépendances. Un renommage peut réutiliser la syntaxe tout en imposant une nouvelle résolution. Invalider les résultats dépendants jusqu’au point fixe. Recalculer `index_digest` sur les entrées triées. Le cache est reconstructible. Une corruption entraîne une reconstruction ou une lacune explicite.

### 4.4 Contrat de couverture

Chaque candidat admis reçoit son `CoverageReport`, même en cas d’arrêt précoce. Un rapport partiel identifie les vérifications non réalisées. `core-policy` recalcule son état à partir des justifications produites par `core-intel`.

| Obligation | Justification minimale |
|---|---|
| 1. Fichiers et configurations | Rapprocher manifeste, fichiers indexés, erreurs de lecture, exclusions et variantes attendues. |
| 2. Points d’entrée | Vérifier commandes, routes, tâches, exports, rappels et outils déclarés. Justifier chaque catégorie inapplicable. |
| 3. Dépendances | Inventorier éléments internes, directs, transitifs, natifs, générés et services externes. Séparer construction, tests et exécution. |
| 4. Résolution | Analyser les sources pertinentes ou utiliser un résumé versionné couvrant appels, retours, rappels et effets. |
| 5. Appels indirects | Justifier les ensembles conservateurs de cibles possibles et relier enregistrements et invocations. |
| 6. Fermeture du graphe | Réconcilier parcours avant et arrière avec l’inventaire global. Documenter les sites irrésolus et tout arrêt anticipé. |
| 7. Flux de données et alias | Pour toute assertion qui en dépend, notamment la dominance, vérifier alias, réaffectations, état partagé, retours et exceptions. Toute inapplicabilité exige une justification. |

```text
CoverageReport {
  report_id, candidate_id, repo_revision, base_tree_digest, scope_digest,
  target_resolution, target_symbol_id?,
  scope { manifest_digest, build_variants[], configurations[], languages[],
          module_ids[], expected_files[], entry_sources[], exclusions[] },
  analyzers[] { id, version, supported_constructs[], rules_digest },
  modules[] { id, expected_files[], indexed_files[], entry_ids[],
              dependency_ids[], checks[], status },
  entries[] { id, kind, source_ref, configuration, symbol_id?, resolution, evidence_refs[] },
  dependencies[] { id, kind, usage, version_or_digest?, treatment, summary_ref?, evidence_refs[] },
  indirect_calls[] { site_id, possible_targets[], completeness_check },
  checks[] { obligation, subject_id, result, evidence_refs[], reason? },
  gaps[], uncertainties[], graph_digest?, path_refs[], traversal_ref?, status
}
Issue { id, site_or_module, cause, affected_claims[], relevance, justification_ref? }
```

- `result` prend `Satisfied`, `Failed`, `Unknown` ou `NotApplicable`. Une obligation manquante ou sans justification vaut `Unknown`.
- `treatment` prend `Analyzed`, `Modeled`, `ExcludedWithProof` ou `Unresolved`. La pertinence `Unknown` est traitée comme `Relevant`. Une exclusion justifiée reste visible.
- Appliquer dans cet ordre `Incomplete` si un échec pertinent est établi, `Indeterminate` s’il reste une incertitude pertinente, puis `CompleteWithinScope` si toutes les obligations applicables sont satisfaites. Une liste vide de lacunes ne suffit jamais.
- Toute lacune pertinente provoque `UnknownCoverageGap` lors de l’analyse achevée et interdit les deux `Dismissed*`. Un arrêt précoce consigne la même restriction dans le rapport partiel. Les preuves positives indépendantes restent utilisables.
- Toute modification de révision, périmètre, cible, configuration, politique, analyseur ou résumé invalide la réutilisation du certificat concerné.

**Filtre statique à zéro token.** Une cible résolue, une couverture complète, un inventaire vérifié et une preuve exhaustive d’absence de chemin permettent de passer directement à `Deciding`. Cette voie ne sollicite ni modèle ni sandbox. Le niveau 1 déterministe du §11 reste possible. Mesurer la latence selon le dépôt et l’état du cache avant de publier un objectif de performance.

<a id="modeles"></a>

## 5. Rôles, modèles et budgets

### 5.1 Séparation des rôles

Le schéma Dual-LLM sépare les contextes et les droits. Les rôles peuvent partager un fournisseur. Aucun rôle ne décide d’un verdict ni de l’ouverture d’un accès externe.

| Rôle | Données accessibles | Sortie recevable |
|---|---|---|
| `quarantined` · Quarantined Extractor | Seul rôle modèle exposé aux extraits hostiles filtrés des alertes, du dépôt ou de la sandbox. Aucun outil, aucune mémoire partagée. | JSON typé marqué `Untrusted`. Aucune instruction exécutable. |
| `investigator` | Faits structurés et vues bornées autorisées par Rust. | Hypothèse à examiner avec références opaques. |
| `skeptic` | Hypothèse et références validées, dans un contexte distinct. | Objection motivée et, le cas échéant, référence à une protection pertinente. |
| `patch_generator` | Contexte minimal autorisé après impact établi et demande de correction. | Proposition de modification limitée à la copie. Aucun droit d’application directe. |

**Assainissement et ancrage AST.** L’analyse de référence conserve la sémantique de l’instantané. Seule la vue transmise au modèle retire les commentaires et masque les chaînes non indispensables. Les indices d’altération du scanner ou d’injection d’instructions sont signalés séparément. Le nettoyage ne lève jamais la provenance.

Rust vérifie chaque symbole, plage de lignes, arête, révision et appartenance au chemin cité. Un symbole existant hors du chemin, une référence inventée ou une protection sans lien avec la valeur examinée donnent `UnverifiedClaim`. Seul un contrôle pertinent ancré sur le chemin ouvre l’obligation de mitigation. L’ancrage seul ne démontre ni la faisabilité, ni l’efficacité de la protection.

### 5.2 Routage et validation

`ModelAdapter` accepte une requête typée, un schéma de réponse, un plafond de sortie, une échéance et une autorisation. Il renvoie une réponse bornée et l’usage ou une erreur typée. La configuration externe associe chaque rôle à un modèle et déclare les capacités attendues. Les adaptateurs ciblent Anthropic, OpenAI, Google et les serveurs locaux compatibles OpenAI, dont Ollama, MLX et vLLM selon leurs capacités vérifiées.

Le choix d’une famille différente pour `skeptic` réduit la dépendance à un seul modèle. Le dossier conserve le routage effectif et l’absence éventuelle de diversité. Aucun changement silencieux de fournisseur.

- Les appels natifs `tool_calls` et le repli structuré `JSON-Action` passent par le même schéma Zod strict et les mêmes contrôles Rust. Le rôle en quarantaine n’a accès à aucun de ces outils.
- Interdire champs inattendus, clés dupliquées, actions libres et conversions implicites. Une réponse invalide autorise au plus **deux corrections après la réponse initiale**, toutes facturées au budget.
- Après épuisement des corrections, enregistrer `ModelOutputInvalid`. Arrêter l’obligation concernée, puis appliquer la matrice. Une preuve positive indépendante reste admissible. Aucun résultat de modèle ne fixe directement `NeedsHumanReview`.
- Les rôles ne choisissent ni l’action suivante hors de la FSM ni le nombre d’itérations. Le contexte, la version des schémas et le destinataire sont contrôlés à chaque transition.

### 5.3 Budgets durs

| Limite par tentative | Comptabilisation imposée par Rust |
|---|---|
| `max_steps` | Transitions de travail, actions, appels, reprises et corrections. Chaque opération consomme un crédit avant lancement. |
| `max_tokens` | Somme des entrées et sorties de tous les rôles. Réserver une borne conservatrice avant chaque appel concurrent, puis solder l’usage attesté. |
| `max_wall_clock_ms` | Échéance monotone commune à l’analyse active, aux attentes, aux transports et aux exécutions. |

Refuser une requête si le fournisseur ne permet pas de borner son coût selon la politique. Si l’usage reste inconnu, conserver la réservation. L’épuisement déclenche `BudgetExhausted`, demande l’annulation des opérations en cours et ferme la planification. Nettoyage, arbitrage et publication disposent d’une enveloppe de clôture distincte, bornée et sans appel modèle. Tout échec de clôture interdit la publication. Une limite globale de concurrence borne également les ressources du lot.

<a id="fsm"></a>

## 6. Machine à états déterministe

`PipelineState` décrit l’avancement. Les preuves, obligations, incidents et motifs d’arrêt sont des données persistantes distinctes. Les lignes d’un même état sont examinées dans l’ordre indiqué, après les règles transversales du §6.2. Aucune transition implicite. Une enquête autorisée implique une cible résolue, une politique compatible, un budget disponible et l’absence de `--static-only`.

### 6.1 Transitions autorisées

| Source | Événement et garde | Destination et effet |
|---|---|---|
| Admission | Identité et entrée valides. | `Queued`. Créer la tentative. |
| `Queued` | Début du traitement. | `Analyzing`. Vérifier l’index, la cible et la couverture. |
| `Analyzing` | Couverture incomplète ou indéterminée. | `UnknownCoverageGap`. Conserver les témoins déjà admis. |
| `Analyzing` | Couverture complète, cible résolue et absence prouvée. | `Deciding` avec certificat statique. |
| `Analyzing` | Couverture complète et chemin faisable prouvé. | `StaticReachable` avec témoin. |
| `Analyzing` | Autre cas et enquête autorisée. | `Investigating` avec obligations ouvertes. |
| `Analyzing` | Autre cas sans enquête autorisée. | `Deciding` avec cause explicite. |
| `StaticReachable` ou `UnknownCoverageGap` | Enquête autorisée et cible résolue. | `Investigating`. Autoriser les lectures bornées. |
| `StaticReachable` ou `UnknownCoverageGap` | Sinon. | `Deciding`. Un mode statique volontaire ne constitue pas un incident. |
| `Investigating` | Protection pertinente ancrée et invoquée pour classer l’alerte. | `MitigationPendingVerification`. Ouvrir l’obligation avant toute conclusion. |
| `Investigating` | Sans protection recevable, hypothèse vérifiable. | `LikelyReachable`. Cet état ne vaut pas preuve. |
| `Investigating` | Enquête terminée sans autre travail. | `Deciding`. Conserver motifs et faits. |
| `MitigationPendingVerification` | Couverture, dominance et universalité établies, contrôle autorisé. | `SandboxPending(Mitigation)` sur la base. |
| `MitigationPendingVerification` | Contrôle non recevable ou indisponible, vérification d’impact distincte possible et autorisée. | `SandboxPending(Reachability)` avec `MitigationIncomplete`. |
| `MitigationPendingVerification` | Sinon. | `Deciding` avec `MitigationIncomplete`. |
| `LikelyReachable` | Test autorisé et disponible. | `SandboxPending(Reachability)` sur la base. |
| `LikelyReachable` | Sinon. | `Deciding` avec motif. |
| `SandboxPending(Mitigation)` | Fin du contrôle. | `Deciding` avec `Verified`, `Refuted` ou `Incomplete`. |
| `SandboxPending(Reachability)` | Fin de vérification. | `Deciding` avec observations admissibles. |
| `Deciding` | `R-Impact` sur la base, correctif demandé, autorisé, disponible, budget suffisant, planification ouverte et `fix_started = false`. | `SandboxPending(Fix)`. Figer `base_assessment` et engager `fix_started = true` dans la même transaction. |
| `SandboxPending(Fix)` | Comparaison terminée ou impossible. | `Deciding`. Joindre les résultats sans modifier la base figée. |
| `Deciding` | Aucun travail restant ou planification fermée. | `Sealing`. Appliquer §8 et figer le contenu à signer. |
| `Sealing` | Dossier durable, signature et relecture valides, commit réussi. | `Finalized`. Publier une référence unique. |
| `Sealing` | Échec de préparation, signature, persistance ou relecture. | `PublicationBlocked`. Aucun verdict exportable. |
| `PublicationBlocked` | Identité et journal fiables, contenu figé reconstituable à l’identique, `retry_count < max_seal_retries`. | `Sealing`. Incrémenter durablement le compteur. |
| `PublicationBlocked` | Contenu perdu, intégrité irrécupérable, abandon ou limite atteinte. | `Aborted` si le journal est inscriptible. Alerte ouverte. |
| `Finalized` ou `Aborted` | Événement ultérieur. | Aucun changement. Toute nouvelle évaluation a une identité distincte. |

### 6.2 Priorités, concurrence et interruption

1. **Intégrité avant reprise.** Vérifier d’abord une éventuelle finalisation durable. Si l’identité ou le journal est incohérent, bloquer la publication. Si le stockage lui-même est indisponible, signaler cet état hors bande sans prétendre avoir persisté une transition.
2. **Arrêt prioritaire.** Depuis tout état de travail, de `Queued` aux variantes de `SandboxPending`, une annulation, une panne bloquante, une échéance ou un budget épuisé mène à `Deciding` avec `scheduling_closed = true`. En `Deciding`, fermer la planification sur place. Ne plus déclencher de modèle, de test ou de correctif. Une mitigation interrompue reste `Incomplete` et un correctif interrompu `AttemptedUnvalidated`.
3. **Gel de décision.** À l’entrée dans `Sealing`, les faits et le préfixe du journal sont figés. Les interruptions de publication suivent le protocole du §10. Elles ne modifient pas la décision préparée. Une demande d’abandon de publication ne produit aucun verdict non signé.
4. **Concurrence.** Chaque événement transporte `attempt_id`, `event_id`, `expected_state`, `expected_seq` et `payload_digest`. Rust vérifie l’autorisation et compare état et séquence en transaction. Un doublon strict renvoie l’effet mémorisé. Une réutilisation divergente, un événement tardif ou une séquence concurrente perdante sont refusés et tracés séparément.
5. **Réparations.** Les corrections bornées restent dans l’état courant et consomment des événements de journal et du budget. Aucun retour libre vers l’enquête. Tout changement de test crée une nouvelle série de comparaison.

<a id="sandbox"></a>

## 7. Sandbox, observation et comparaison

### 7.1 Contrat d’isolation

Avant la première vérification dynamique de la session et après tout changement de profil, d’image ou de daemon, `core-sandbox` exécute un conteneur témoin avec les mêmes restrictions. Vérifier l’identité non privilégiée, le refus réel d’écriture sur `/repo-ro`, l’absence de route externe, le blocage d’une sortie vers une cible témoin contrôlée et les limites effectives. Un simple échec DNS ne prouve pas le confinement. Une vérification impossible ou négative donne `InfraError(IsolationCheckFailed)` et désactive la sandbox de la session.

| Ressource | Exigence |
|---|---|
| Exécution | Conteneur éphémère par exécution, image locale identifiée par empreinte, utilisateur non-root, `--cap-drop=ALL` et `no-new-privileges`. |
| Réseau | `--network=none`, sans port publié. La boucle locale du conteneur peut subsister. Aucun accès au socket Docker ni aux services hôte. |
| Fichiers | Système racine en lecture seule. Instantané vérifié monté sous `/repo-ro:ro` sans sous-montage inscriptible. Copie de travail neuve dans `/work` en tmpfs borné. |
| Ressources | Quotas obligatoires de CPU, RAM, PIDs, stockage temporaire, volume de sortie et durée. Dépendances hors ligne et données de test synthétiques. |
| Secrets | Aucun secret hôte, jeton de fournisseur, clé de signature ou identifiant de notification. Si la politique interdit de monter un instantané contenant des secrets, bloquer le test. |
| Fin de vie | Destruction sur succès, erreur, dépassement ou annulation. Registre des ressources par tentative, réconciliation au redémarrage et alerte en cas de nettoyage non confirmé. |

Un crash applicatif, un dépassement de mémoire ou un délai expiré invalide l’observation dépendante et déclenche le nettoyage local. Les autres candidats continuent si le confinement reste fiable. Un incident de confinement met fin à toute nouvelle exécution concernée.

**Circuit breaker.** Par invocation, l’état `Closed` passe à `Open` après trois pannes consécutives du daemon par défaut. Le délai de refroidissement positif est fixé par la politique. En `Open`, répondre immédiatement `InfraError(CircuitBreakerOpen)`. À l’échéance, `Half-Open` autorise une seule sonde contrôlée. Son succès rétablit `Closed` et remet le compteur à zéro. Son échec réouvre le circuit. Un échec fonctionnel du code testé n’est pas une panne du daemon. Le circuit ne peut pas réactiver une session dont le contrôle d’isolation a échoué.

### 7.2 Oracle indépendant et protection existante

L’oracle est un contrôleur de confiance distinct du code testé. Il définit avant l’exécution la propriété, le stimulus, le signal observé, le contrôle de disponibilité et les critères de réussite. Il lie l’observation à l’exécution, au sujet, au profil et aux empreintes attendues. Le code testé ne peut ni modifier l’assertion ni écrire le résultat de confiance. `stdout`, `stderr`, une déclaration du modèle et un code de sortie nul servent uniquement au diagnostic.

Sans collecteur qualifié, sans observation attribuable ou dans un environnement non reproductible, le résultat est `Inconclusive`. Une absence de violation observée ne prouve pas une protection universelle.

Une mitigation `Verified` exige simultanément les quatre conditions suivantes sur la base non modifiée.

1. Cible résolue, couverture `CompleteWithinScope` et ensemble de chemins non vide.
2. **Dominance** de la protection avant tout usage sensible de la valeur concernée. Un rejet termine le flux. Une transformation autorise seulement la valeur contrôlée.
3. **Universalité** sur tous les chemins admis, y compris alias, retours, exceptions et réaffectations. Toute incertitude pertinente bloque la preuve.
4. **Observation attribuable** du passage par la protection et du rejet ou de la neutralisation attendue, avec un contrôle de disponibilité positif.

Une branche non couverte empêche le classement, même si une vérification ponctuelle réussit. Un impact valide malgré une hypothèse incomplète la réfute sur le chemin observé. Une contradiction entre deux preuves complètes et indépendantes relève de `R-Conflict`.

### 7.3 Correctif et vérification différentielle

L’application d’un diff autorisé ne touche que la copie éphémère. Rust vérifie son périmètre, sa correspondance avec la base et l’empreinte de l’arbre résultant. Le contrôle d’une protection existante utilise `mitigation.control_run_ref`. Il ne remplit jamais `before.security`.

| Propriété | Base initiale | Copie corrigée | Invariant |
|---|---|---|---|
| Sécurité | `before.security = Fail` avec violation effectivement observée. | `after.security = Pass` avec propriété rétablie. | Même stimulus, test, oracle et critère de disponibilité. |
| Régression | `before.regression = Pass`. | `after.regression = Pass`. | Même suite de référence non vide, aucun test retiré, ignoré ou modifié. |

La suite de référence couvre le dépôt entier ou le module affecté et ses dépendants directs selon une politique figée avant comparaison. L’image, le runner, les configurations, les dépendances installées, les fixtures et l’état initial des services restent identiques. Seules les différences couvertes par le diff explicitement autorisé sont recevables. En v0.1, un changement d’environnement non comparable relève du conseil de mise à niveau et ne permet pas `ValidatedFix`.

Chaque test prend `Pass`, `Fail`, `Inconclusive`, `NotRun` ou `NotApplicable`. Seule la combinaison du tableau autorise `R-Fix`. Une lacune de couverture conservée limite le résultat au stimulus et au périmètre testés. Elle figure dans `caveats[]`.

**Réparation bornée.** Pour une erreur syntaxique ou d’import d’un test, le rôle en quarantaine extrait uniquement un diagnostic filtré. Le contrôleur valide toute correction autorisée. Maximum de deux corrections après le premier essai sur l’ensemble de la série, sans changement d’oracle ni affaiblissement de l’assertion. Si `test_digest` change, archiver la série antérieure et recommencer les quatre vérifications. Aucun mélange de séries.

<a id="verdicts"></a>

## 8. Matrice de décision P0

### 8.1 Admissibilité et ordre de priorité

Le moteur pur reçoit les faits filtrés et justifiés, la version de politique, les obligations et les incidents. Il vérifie la correspondance du candidat, du sujet, de la révision et du périmètre. Un fait portant sur une autre tentative est refusé. Une identité de preuve disputée qui affecte la décision constitue un conflit. Une identité de tentative irrécupérable bloque la publication au §6.

Lorsqu’une vérification de protection révèle elle-même un impact, la protection reste une hypothèse réfutée. Le conflit suppose deux preuves autonomes déjà recevables.

Le moteur calcule d’abord `base_assessment` avec **la première règle applicable**. Une fois la base figée, `R-Fix` est la seule règle autorisée à changer le verdict principal. L’ordre d’arrivée des faits n’influence jamais le résultat.

| Priorité et identifiant | Condition | Verdict | `proof_origin` |
|---|---|---|---|
| 1 · `R-Conflict` | Preuves admissibles incompatibles sur le même périmètre, ou attribution déterminante disputée. | `NeedsHumanReview` | `None` |
| 2 · `R-Impact` | Observation fiable du comportement préjudiciable sur la base. Une hypothèse incomplète de protection est réfutée sur le chemin observé. | `DemonstratedImpact` | `RuntimeObserved` ou `Both` |
| 3 · `R-Mitigation` | Protection invoquée et ancrée, obligation non satisfaite ou interrompue sans impact démontré. | `NeedsHumanReview` | `None` |
| 4 · `R-Protected` | Classement autorisé et protection vérifiée selon le §7.2. | `DismissedMitigated` | `Both` |
| 5 · `R-Absence` | Classement autorisé et preuve exhaustive d’absence de chemin depuis tout point d’entrée admissible. | `DismissedUnreachable` | `Static` |
| 6 · `R-Reachable` | Témoin statique de faisabilité ou observation indépendante d’accès à la cible, sans règle antérieure applicable. | `ConfirmedReachable` | `Static`, `RuntimeObserved` ou `Both` |
| 7 · `R-Default` | Tous les autres cas, notamment cible manquante ou ambiguë sans preuve attribuable. | `NeedsHumanReview` | `None` |
| Après la base · `R-Fix` | Base `DemonstratedImpact`, diff vérifié et comparaison complète conforme au §7.3. | `ValidatedFix` | `RuntimeObserved` |

**Compatibilité.** Les politiques v3 utilisent `R-Mitigated` pour `R-Protected` et `R-Unreachable` pour `R-Absence`. Cette correspondance sert à la lecture humaine. Le rejeu applique exclusivement la politique épinglée et conserve ses identifiants signés. Une politique inconnue ne peut pas être remplacée par la dernière version.

### 8.2 Effets et garde-fous

- **Classement autorisé** exige `Resolved`, `CompleteWithinScope`, toutes les obligations de la règle satisfaites et aucun incident bloquant sur la tentative. Annulation, incident d’infrastructure, dépassement de temps, budget épuisé ou vérification indispensable inachevée interdisent les deux `Dismissed*`.
- **Origine** décrit les preuves du verdict retenu. `Both` sur un impact exige une observation valide et un témoin statique indépendant du chemin correspondant. Une preuve statique seule ne démontre aucun impact. Pour `NeedsHumanReview`, les origines des faits conservés restent dans `facts[]`.
- **Sujet** vaut `Base` pour les sept premières règles et `Patched` seulement pour `R-Fix`. `base_assessment` conserve sa règle, son verdict, son origine et ses références même après un correctif validé.
- **Revue** vaut `review_required = true` pour `NeedsHumanReview`, annulation, correctif tenté sans validation, ou incident, panne de modèle ou épuisement affectant une obligation ouverte. Les limites indépendantes d’un témoin restent dans `caveats[]`. Un mode statique choisi sans incident n’impose pas de revue à lui seul. Les motifs et limites sont dédupliqués puis triés par code, sujet et identifiant de preuve.
- **Annulation** interrompt le travail restant. Une preuve positive déjà indépendante demeure recevable. Une comparaison inachevée ne valide jamais le correctif. Une correction ne supprime jamais le constat sur la base.
- **Projection consultative** conserve le résultat SARIF d’origine et sa sévérité. Ajouter une propriété de diagnostic sous un espace de noms Lynceus. Ne jamais créer de `suppressions`, transformer une annotation en exclusion ni écraser les décisions préexistantes de l’utilisateur.

<a id="preuves"></a>

## 9. Dossier de preuve et audit hors ligne

### 9.1 Contrat logique

Le dossier autonome contient le manifeste canonique, le sceau détaché et tous les objets référencés nécessaires au rejeu. L’auditeur dispose séparément de ses clés publiques approuvées, de ses règles de confiance et des versions de politique acceptées. Le dossier ne peut pas se désigner lui-même comme autorité.

Dans le schéma logique, `?` indique un champ conditionnel et `[]` une collection. Les identifiants uniques relient les objets. Un champ absent n’équivaut jamais à une preuve positive.

```text
EvidenceBundle {
  schema_version, attempt_id, candidate_id, source_type, source_record_digest,
  repo_id, repo_revision, base_tree_digest, scope_digest,
  target_resolution, target_symbol_id?,
  policy_version, policy_digest, decision_rule_id, isolation_profile,
  verdict, subject, advisory, review_required, proof_origin,
  base_assessment { verdict, proof_origin, rule_id, evidence_refs[] },
  facts[] { claim, subject, origin, status, evidence_refs[] },
  caveats[] { code, detail, evidence_refs[] },
  uncertainty_reasons[] { code, phase, subject, affected_claims[], evidence_refs[] },
  coverage_status, coverage_assumptions[], coverage_report_ref,
  validated_path_ids[][], static_certificate_ref?, mitigation_symbol_id?,
  mitigation { status, dominance_ref?, all_paths_ref?, control_run_ref? },
  patch { status, kind?, diff_digest?, applied_tree_digest?, application_ref? },
  remediation[] { tier, upgrade?, patch_ref?, unverified_guidance_ref? },
  comparison_id?, regression_scope_ref?,
  before { security, regression }, after { security, regression },
  runs[], incidents[], obligations[], budgets_ref, routing_ref?,
  transitions_ref, frozen_seq, artifacts[] { id, kind, digest, length, provenance }
}
TestRecord {
  test_id?, test_digest?, oracle_digest?, status, run_refs[], reason?
}
Run {
  run_id, comparison_id?, purpose, subject, tree_digest, patch_digest?,
  test_digest, stimulus_digest, oracle_digest,
  environment { image_digest, runtime_id, runner_digest, config_digest,
                dependency_manifest_digest, installed_dependencies_digest,
                fixtures_digest, service_state_ref, sandbox_profile_digest },
  reproducibility, completion, assertion_result, expected_ref, observed_ref?,
  sandbox_exit_code?, sandbox_infra_error?, tainted_stderr_excerpt?
}
Seal {
  domain, canonicalization_version, hash_algorithm, signature_algorithm,
  key_id, sealed_at, bundle_digest, signature
}
```

`before` et `after` contiennent chacun deux `TestRecord`. En l’absence de comparaison, utiliser `NotRun` ou `NotApplicable` avec motif. `mitigation.status` appartient à `NotInvoked`, `Verified`, `Refuted` ou `Incomplete` au moment du gel. `patch.status` appartient à `NotRequested`, `Unavailable`, `AttemptedUnvalidated` ou `Validated`. Un état d’exécution en attente ne peut pas figurer comme succès dans un manifeste scellé.

`advisory` est vrai uniquement pour les deux verdicts consultatifs. `remediation[]` contient au plus un élément de chaque niveau, trié par niveau. Chaque élément suit exclusivement le schéma de son niveau. L’ensemble vide est valide. Les références vont vers des objets vérifiables par leur empreinte. Le manifeste et le sceau sont exclus de leur propre inventaire.

### 9.2 Canonicalisation et signature

1. Refuser les champs inconnus pour la version sélectionnée, les clés dupliquées, l’Unicode invalide et les références incohérentes. Le profil Lynceus exclut les flottants. Les entiers JSON sont compris entre `-9007199254740991` et `9007199254740991`. Au-delà, le schéma exige des chaînes décimales canoniques.
2. Trier les collections qui représentent des ensembles selon leur identifiant stable avant canonicalisation. Préserver l’ordre des séquences, des étapes de chemin et des événements. JCS trie les propriétés des objets et conserve l’ordre des tableaux.
3. Sérialiser le manifeste sans sceau en UTF-8 selon RFC 8785. Calculer `bundle_digest = SHA-256(JCS(EvidenceBundle))`. Encoder les empreintes SHA-256 en 64 caractères hexadécimaux minuscules. Pour les objets binaires, hacher les octets effectivement conservés et vérifier leur longueur.
4. Construire une enveloppe avec `domain = "EvidenceBundle"`, `canonicalization_version = "RFC8785"`, `hash_algorithm = "sha256"`, `signature_algorithm = "ed25519"`, `key_id`, `sealed_at` et `bundle_digest`. Signer avec Ed25519 les octets JCS de cet objet sans le champ `signature`. Ajouter la signature en Base64 standard avec remplissage au sceau détaché.
5. Figer `sealed_at` en UTC au format RFC 3339 et la clé sélectionnée dès la préparation du scellement. Une reprise conserve ces valeurs et le manifeste. Une clé indisponible ou refusée bloque la publication sous cette identité.

**Temps et révocation.** `sealed_at` est une déclaration signée de l’horloge locale. Il ne prouve pas à lui seul l’antériorité à une révocation. Par défaut, une clé inconnue, non autorisée ou révoquée est refusée. Une politique historique peut admettre une signature antérieure uniquement sur preuve temporelle indépendante et vérifiable. Si la politique exige des informations de révocation récentes et que l’état local est périmé, l’audit échoue explicitement.

### 9.3 Contrat de `verify-bundle`

L’audit est reproductible par un lecteur indépendant du CLI, sans réseau, dépôt, Docker, modèle ni clé privée. Il ne déclenche aucun code fourni dans le dossier.

1. Vérifier les limites de lecture, le schéma, le domaine, les algorithmes, l’identité attendue de la tentative et, si fournis, le candidat, la révision et l’empreinte attendus par l’appelant.
2. Recalculer le manifeste canonique, vérifier l’empreinte, la signature et l’autorisation de la clé depuis le magasin local indépendant. Sans identité externe attendue, l’audit confirme uniquement l’identité contenue dans le dossier.
3. Vérifier l’unicité, la taille, l’empreinte et la résolution de chaque objet, le préfixe du journal jusqu’à `frozen_seq` et le lien de chaque preuve avec son sujet.
4. Charger une implémentation locale autorisée de la politique exacte. Recalculer la couverture, l’admissibilité des observations, la concordance des séries, `base_assessment`, puis la matrice et les champs dérivés. Refuser les incohérences, y compris dans les conseils.
5. Renvoyer `ValidEvidence` avec la décision reproduite ou `InvalidEvidence` avec motif typé. Un échec d’audit ne produit aucun nouveau verdict de sécurité.

Le rejeu vérifie les données signées et la décision qui en découle. Il ne réexécute pas le logiciel et ne garantit ni la justesse d’un analyseur défectueux ni l’intégrité d’un hôte déjà compromis.

<a id="stockage"></a>

## 10. Stockage, publication et reprise

### 10.1 Implantation locale

| Emplacement | Contenu et durée de vie |
|---|---|
| `~/.config/lynceus/` | Configuration opérateur, `operator.key` privée avec permissions `0600` sous Unix ou ACL équivalentes, clé publique et politique de confiance protégée. |
| `~/.local/share/lynceus/ledger.sqlite` | Journal, projections d’état et verdicts. Stockage local compatible WAL. |
| `~/.local/share/lynceus/objects/sha256/` | CAS immuable des rapports, exécutions, correctifs recevables, manifestes et sceaux. |
| `~/.local/share/lynceus/repos/<repo_id_hash>/index.sqlite` | Cache isolé et reconstructible par dépôt. |
| `~/.local/share/lynceus/repos/<repo_id_hash>/traces/` | Diagnostics JSONL filtrés, avec durée de conservation configurable. |

Lancer le stockage avec `journal_mode=WAL` et vérifier le mode obtenu. Activer et relire `synchronous=FULL` et `foreign_keys=ON` sur chaque connexion concernée. Borner l’attente en cas de contention, maintenir les checkpoints et tester les restaurations avec le CAS associé. Un fichier WAL actif fait partie de l’état à sauvegarder par une méthode cohérente.

### 10.2 Contraintes du journal

| Relation | Invariant |
|---|---|
| `attempts` | Identité immuable, état courant et dernière séquence mis à jour sous comparaison de version. Projection reconstructible. |
| `transitions` | Clé unique `(attempt_id, seq)`, unicité de `(attempt_id, event_id)`, charge hachée et effet conservé. |
| `artifacts` et associations | Objets référencés par type, longueur et empreinte. Liens avec la tentative et les faits. |
| `seal_intents` | Contenu à signer figé, clé, date, dernière séquence couverte et références durables. |
| `sealed_verdicts` | Une seule ligne par `attempt_id`, référence du manifeste, sceau et décision immuables. |
| `watched_repos`, `advisory_seen`, `notification_outbox` | Projections opérationnelles modifiables de v0.2, séparées de l’historique signé. |

Interdire `UPDATE` et `DELETE` sur les transitions et verdicts scellés par déclencheurs. Interdire les écritures de remplacement sur ces tables, y compris `INSERT OR REPLACE`. Restreindre les migrations et les accès au fichier. Ces protections réduisent les modifications accidentelles. Un administrateur de l’hôte peut supprimer ou restaurer une ancienne base. La détection d’une disparition complète exige un témoin externe indépendant.

### 10.3 Publication atomique du point de vue du lecteur

Une transaction SQLite ne couvre pas les fichiers du CAS. La visibilité du verdict dépend uniquement d’un commit final référençant des objets déjà durables.

1. Écrire les objets filtrés dans des fichiers temporaires sur le même volume que leur destination. Synchroniser, installer sans écrasement, synchroniser le répertoire lorsque requis et relire. Si une clé existe, vérifier contenu et longueur avant réutilisation.
2. Pour chaque événement, engager ensemble dans SQLite la séquence, les références aux objets durables et la nouvelle projection d’état. Les références provisoires de scellement restent privées.
3. Au passage vers `Sealing`, figer le préfixe du journal incluant cette transition, les références de décision et l’intention de signature. Construire le manifeste à partir de ce préfixe. Les reprises ultérieures et `Finalized` se situent après `frozen_seq`. Cette séparation évite toute référence circulaire.
4. Stocker manifeste et sceau dans le CAS, puis exécuter une relecture vérifiée. Dans une seule transaction conditionnelle, insérer le verdict scellé, ajouter `Finalized`, mettre à jour la projection et, en v0.2, enregistrer les livraisons éligibles dans la file. Aucune livraison avant le commit.
5. Une panne avant commit peut laisser des objets sans référence. Les conserver jusqu’à réconciliation des intentions et tentatives. Toute purge exige de prouver qu’aucune référence protégée n’en dépend. Le délai des traces JSONL ne s’applique jamais aux preuves.

### 10.4 Reprise déterministe

| Dernier état fiable | Action au redémarrage |
|---|---|
| `Finalized` | Relire et vérifier le dossier existant. En cas d’altération, bloquer l’export et signaler `InvalidEvidence` sans réécrire l’historique. |
| État de travail | Réconcilier les conteneurs, consigner `Interrupted`, fermer la planification et aller à `Deciding` avec les faits durables. |
| `Deciding` | Rejouer l’arbitrage sans relancer d’opération externe. Respecter la base figée et `fix_started`. |
| `Sealing` ou `PublicationBlocked` | Vérifier d’abord si le commit final existe. Sinon, passer par `PublicationBlocked` et réessayer le contenu identique dans la limite de `max_seal_retries`. |
| `Aborted` | Ne rien publier. Une nouvelle analyse crée une autre tentative. |
| Journal illisible ou identité incertaine | Suspendre la publication, conserver un diagnostic indépendant et exiger une récupération fiable avant reprise. |

Après un commit dont l’accusé de réception a été perdu, rechercher le verdict par `attempt_id` avant de répéter toute écriture. Un échec d’export ou de notification ultérieur laisse la décision scellée intacte.

<a id="cli"></a>

## 11. Interface, remédiation et suivi

### 11.1 Commandes

| Commande | Version | Contrat |
|---|---|---|
| `lynceus init` | v0.1 | Créer la configuration et les clés en dehors du dépôt. Préserver les clés existantes. |
| `lynceus verify` | v0.1 | Évaluer sur `--repo` et `--rev` des entrées `--sarif`, `--cve` ou `--source` OSV/GHSA. |
| `lynceus scan-ai` | v0.1 | Examiner les candidats du modèle de flux sur le même instantané avec la même politique. |
| `lynceus verify-bundle` | v0.1 | Vérifier hors ligne le dossier, sa signature et sa décision selon le §9. |
| `lynceus watch` | v0.2 | Enregistrer un dépôt, installer une planification ou consulter l’état via `add`, `install` et `status`. Le cycle délègue l’évaluation à `verify`. |

`--static-only` désactive les modèles, Docker et les tentatives de correctif. Il laisse les transports d’import autorisés par la politique. `--local-only` bloque les sorties distantes, indépendamment du choix statique ou dynamique. Combiner les deux pour une analyse statique locale. `verify-bundle` fonctionne toujours hors ligne.

Les sorties séparent état technique, verdict éventuel, origine, limites, revue requise et références de preuve. Un lot liste toutes les tentatives, y compris celles bloquées ou abandonnées. Un lot vide ou partiellement traité ne prouve pas l’absence de risque.

### 11.2 Conseils de remédiation signés

`RemediationAdvice` est préparé avant scellement. Aucun conseil ne modifie le verdict sur la base ni n’applique un changement dans le dépôt.

| Niveau | Validation exigée | `verify` | `watch` |
|---|---|---|---|
| 1 · Mise à niveau déterministe | `package`, `installed`, `fixed_range`, éventuelle `fixed_version` et relation directe ou transitive vérifiés contre l’avis et le verrou. | Détails structurés. | Résumé local structuré si disponible. |
| 2 · Correctif vérifié | Diff référencé et `ValidatedFix` établi par la matrice. | Diff contrôlé, empreinte et limites. | Référence uniquement. |
| 3 · Conseil non vérifié | Proposition filtrée, explicitement étiquetée « Non vérifié, revue requise ». | Sur demande lorsque la politique l’autorise. | Interdit, y compris la génération et le stockage dans une tentative `watch`. |

Parser les versions selon l’écosystème avec SemVer ou PEP 440. Séparer valeur de version et expression de plage. Les champs destinés à affichage direct utilisent une grammaire stricte sans texte libre, espaces ou retours à la ligne. Vérifier les intervalles affectés, la version installée et les contraintes connues. Si les données divergent ou si une relation transitive reste incertaine, omettre la recommandation précise et expliquer la limite. Une version annoncée corrigée ne garantit pas la compatibilité du projet.

### 11.3 Suivi incrémental en v0.2

Le planificateur utilise un timer système, `launchd`, le Planificateur de tâches Windows ou une planification CI. Il résout la branche locale en commit immuable à chaque cycle. Aucun `git pull` ni changement du répertoire de travail. Une exclusion mutuelle par dépôt et profil évite les cycles concurrents.

| Projection | Champs utiles |
|---|---|
| `watched_repos` | `repo_id`, chemin local privé, branche, `repo_revision`, `lockfile_sha256`, `index_digest`, périmètre, politique, analyseurs et date du dernier cycle réussi. |
| `advisory_seen` | Dépôt, identifiant de l’avis, cible, empreinte de l’avis, date de modification, première observation, dernière clé d’évaluation réussie et dernier verdict notifié. |
| `notification_outbox` | Identité de livraison, tentative, empreinte du dossier, canal, destination approuvée, état et compteur de reprises. |

Réévaluer un avis nouveau ou modifié, une révision, un index, un manifeste de verrous, une cible, une configuration, un profil ou une politique modifiés. Pour plusieurs verrous, calculer `lockfile_sha256` sur les chemins et empreintes ordonnés. Distinguer absence justifiée de verrou et échec de lecture. Réexaminer les classements antérieurs même à dépendances inchangées.

Enregistrer le succès par candidat après `Finalized`. Garder les échecs et publications bloquées dans la file de reprise. Une indisponibilité de source ne signifie jamais « aucun avis ». Un cycle partiel ne doit pas faire avancer un marqueur qui empêcherait sa reprise. Le même filtre statique que `verify` traite les absences prouvées sans token et sans notification.

### 11.4 Notifications déterministes

Notifier après `Finalized` pour `ConfirmedReachable`, `DemonstratedImpact`, `ValidatedFix` et `NeedsHumanReview`. Garder `DismissedUnreachable` silencieux. `DismissedMitigated` est silencieux par défaut et configurable. Un incident technique de publication est signalé localement comme tel, sans notification de verdict.

| Canal | Données admises |
|---|---|
| Bureau local | Identifiants validés, verdict, origine, résumé déterministe du niveau 1, référence du niveau 2 et chemin local facultatif. |
| GitHub Issue, webhook ou messagerie distante | Gabarit fixe, `attempt_id` et `bundle_digest` uniquement comme valeurs variables. Aucun chemin, lien local, secret, code, prose d’avis, texte de modèle ou extrait d’erreur. |

Rust construit le message à partir du dossier vérifié. Le transport reçoit un droit neuf pour chaque envoi. Dédupliquer par tentative, canal et destination, puis distinguer livraison confirmée, refus et résultat inconnu. Utiliser une clé d’idempotence distante si le service la prend en charge. Sans accusé de réception fiable, ne pas promettre une livraison unique. Aucune panne de livraison ne modifie le verdict.

<a id="recette"></a>

## 12. Critères d’acceptation

Les 43 cas de référence de la v3 sont conservés ci-dessous. Les cas X complètent les garanties de la v3.1. Ils décrivent des résultats attendus à vérifier sur des jeux contrôlés. Leur présence dans cette spécification ne vaut pas réussite des tests.

### 12.1 Machine à états et couverture

| Cas | Situation contrôlée | Résultat attendu |
|---|---|---|
| M-A | Protection pertinente ancrée sur le chemin. | Passage par `MitigationPendingVerification`, sans classement direct. |
| M-B | Branche non protégée ou valeur remplacée, sans impact observé. | `NeedsHumanReview` même si un test ponctuel passe. |
| M-C | Contrôle de protection interrompu malgré un témoin statique. | `NeedsHumanReview`, `MitigationIncomplete`, `Timeout` et témoin conservé. |
| M-D | Protection universelle et contrôle attribué sur la base. | `DismissedMitigated` consultatif après scellement, hors conflit. |
| M-E | Impact observé malgré la protection proposée. | `Refuted` et `DemonstratedImpact` si l’observation est valide. |
| M-F | Deux événements concurrents ou rappel tardif. | Une seule transition recevable et au plus un verdict. |
| M-G | Échec d’écriture après calcul. | `PublicationBlocked` puis reprise bornée et idempotente. |
| M-H | Symbole absent ou hors chemin, couverture lacunaire et témoin valide. | `UnverifiedClaim` et `ConfirmedReachable`. Aucun déclassement par simple affirmation. |
| C-A | Aucune lacune listée, inventaire des entrées non vérifié. | `Indeterminate`. Aucun classement. |
| C-B | Rappel pertinent irrésolu hors du parcours arrière connu. | `Incomplete` et `UnknownCoverageGap` même si un contrôle passe. |
| C-C | Influence inconnue d’une dépendance opaque. | Les deux classements sont interdits. Une exclusion manuelle seule est insuffisante. |
| C-D | Module incomplet dont l’indépendance est démontrée pour toutes les variantes. | Lacune visible, couverture complète possible pour le candidat. |
| C-E | Cible résolue, couverture complète et absence prouvée. | `DismissedUnreachable` consultatif, alerte visible sans suppression ajoutée. |
| C-F | Nouvelle configuration exposant une entrée supplémentaire. | Certificat précédent invalidé, nouvelle évaluation. |

### 12.2 Preuves et frontières de confiance

| Cas | Situation contrôlée | Résultat attendu |
|---|---|---|
| E-A | Dossier intact, clé et politique connues. | Reproduction de l’identité, des origines, de la règle et du verdict. |
| E-B | Altération du verdict, de la révision, de la politique, du conseil ou d’un objet. | `InvalidEvidence` malgré un recalcul local des empreintes sans signature autorisée. |
| E-C | Rapport absent, clé interdite ou autre tentative que celle attendue. | Rejet de l’audit. |
| E-D | Sortie du processus à zéro et texte de succès, sans assertion indépendante. | `Inconclusive`. |
| E-E | Test de sécurité réussi après correction et régression incomplète. | Aucun `ValidatedFix`. Base préservée. |
| E-F | Impact initial et quatre contrôles conformes avec diff vérifié. | `ValidatedFix` sur copie, base et règle initiales conservées. |
| E-G | Réécriture du journal ou indisponibilité du signataire. | Modification refusée ou publication bloquée. Aucun export non signé. |
| F-A | Import d’entrée/sortie interdit dans le runtime. | Échec CI du contrôle de dépendances. |
| F-B · v1.0 | Accès du runtime isolé aux témoins disque, secrets, Docker et réseau. | Refus par le système d’exploitation. |
| F-C | Mauvais rôle, autre session ou droit consommé. | Refus journalisé sans effet métier. |
| F-D | Destination distante ou redirection en mode local. | Aucune connexion distante. |
| F-E | Secret témoin dans une requête modèle. | Charge filtrée ou requête refusée avant transport. |
| F-F · v1.0 | Confinement ou authentification IPC invérifiable. | Arrêt explicite du profil sans repli. |

### 12.3 Arbitrage et exploitation

| Cas | Situation contrôlée | Résultat attendu |
|---|---|---|
| V-A | Témoin statique faisable et mode statique volontaire. | `ConfirmedReachable`, `Static`, sans revue imposée. |
| V-B | Accès observé seul, puis avec preuve statique indépendante. | `RuntimeObserved` puis `Both`. |
| V-C | Panne d’un service avec puis sans témoin statique valide. | `ConfirmedReachable` avec revue, puis `NeedsHumanReview`. |
| V-D | Vérification de protection interrompue, sans impact établi. | `R-Mitigation` prime sur `R-Reachable`. |
| V-E | Observation dans un environnement non reproductible. | Observation exclue, revue en l’absence d’autre preuve. |
| V-F | Certificat d’absence et observation positive valides sur la même base. | `R-Conflict`. |
| V-G | Annulation ou délai dépassé pendant la régression du correctif. | `DemonstratedImpact` conservé, correctif non validé et revue requise. |
| V-H | Un test négatif sans couverture ni témoin suffisants. | `NeedsHumanReview`. |
| V-I | Mêmes faits recevables dans des ordres différents. | Même règle, verdict, origines et motifs ordonnés. |
| V-J | Impact valide malgré une proposition de mitigation incomplète. | `R-Impact` prime, proposition réfutée sur le chemin observé. |
| W-A · v0.2 | Nouvel avis sur une fonction prouvée inaccessible. | Suivi silencieux, zéro token et aucune notification. |
| W-B · v0.2 | Changement de code à verrou identique. | Filtre statique relancé et notification après finalisation si le verdict devient éligible. |
| W-C | Texte libre dans une version annoncée corrigée. | Valeur rejetée, aucun affichage dans les notifications. |
| W-D · v0.2 | Notification distante d’un impact. | Autorisation unique, uniquement les deux identifiants permis. |
| W-E | Référence corrective distante nécessaire et interdite. | Aucun accès, `Ambiguous` et `NeedsHumanReview`. |
| W-F | Trois pannes consécutives du daemon sur vingt candidats. | Circuit ouvert pendant le délai, témoins statiques conservés et sonde unique après le délai. |

### 12.4 Vérifications complémentaires

| Cas | Résultat à démontrer |
|---|---|
| X-01 | Un changement du répertoire de travail pendant l’analyse ne modifie ni l’index ni le matériel de test. Une archive divergente est refusée. |
| X-02 | Une vue assainie conserve ses origines. Une citation non valide et une sortie de quarantaine ne peuvent pas obtenir de capacité. |
| X-03 | Les deux modes d’appel d’outils respectent les mêmes permissions. Après deux corrections invalides, un témoin valide survit. |
| X-04 | Le budget inclut les réservations concurrentes et les reprises. Son épuisement ferme le travail actif et permet la clôture bornée. |
| X-05 | L’incertitude statique en mode statique ne déclenche aucun modèle ni conteneur. Une référence MCP modifiée est signalée et bloquée. |
| X-06 | Un changement de test invalide toute la série. Les quatre résultats doivent être obtenus à nouveau sous une seule identité de comparaison. |
| X-07 | Une panne avant puis après le commit final laisse respectivement zéro puis un verdict visible. Le rejeu de l’événement ne crée aucun doublon. |
| X-08 | Deux lecteurs indépendants reproduisent les mêmes octets JCS, empreintes et décisions. Les tableaux ordonnés ne sont jamais permutés. |
| X-09 | Un échec du contrôle d’isolation empêche tout test de la session. Un conteneur abandonné est retrouvé au redémarrage. |
| X-10 | L’index incrémental et une reconstruction complète donnent les mêmes faits, y compris après renommage et changement de configuration. |
| X-11 | Une date locale antérieure à une révocation ne suffit pas à faire accepter une clé interdite. |
| X-12 · v0.2 | Une reprise de livraison ne modifie pas le verdict. Un cycle partiel conserve les candidats à réessayer. Aucun conseil de niveau 3 dans `watch`. |
| X-13 | Chaque adaptateur respecte les contrats du §2. Un port de stockage défaillant ne peut produire de publication partielle. |
| X-14 | La voie de vérification d’impact reste ouverte si la protection est indéterminée et si la vérification est autorisée. |
| X-15 | Les projections Markdown neutralisent les ressources actives et les journaux filtrent les secrets avant persistance. |

**Qualification d’une livraison.** Figer corpus, résultats attendus, politiques, versions des outils et profils d’hôte. Publier séparément taux de revue, erreurs de classement, couverture, latences à froid et à chaud, tokens consommés, disponibilité de la sandbox et réussite du rejeu. Toute évolution vers une suppression automatique exigerait une évaluation indépendante et une nouvelle politique explicite.

<a id="grille"></a>

## Annexe A. Traçabilité des 33 exigences

La colonne v3 renvoie aux lignes de la spécification originale de 478 lignes. **E** indique que le comportement principal était explicite. **P** indique une description partielle, contradictoire ou dépourvue d’un contrat nécessaire. Les sections et tests indiqués concernent la présente révision. Les statuts portent sur la documentation. La revue classe 18 exigences comme explicites et 15 comme partielles dans la v3. Les compléments de la v3.1 incluent notamment les ports du cœur hexagonal, le typage de la provenance et le contrat de publication entre SQLite et le CAS.

| ID | Exigence | v3 · lignes | Responsable principal | Spécification et contrôle |
|---|---|---|---|---|
| O1 | FSM pilotée par Rust | P · 46–93 | `core-policy` | §6 · M-F, X-05 |
| O2 | Dual-LLM et quarantaine sans outils | P · 29, 391, 436, 456 | `agent-runtime` | §5 · X-02 |
| O3 | Investigator, Skeptic et vérification croisée | E · 50, 68, 436 | `agent-runtime` | §5 · M-A, M-H |
| O4 | Routage par rôle et modèle configurable | E · 435–436 | `model-transport` | §5 · F-C, F-D |
| O5 | Schémas stricts et repli JSON | P · 348–349, 437 | `agent-runtime` | §5 · X-03 |
| O6 | Réparation bornée des tests | P · 91, 456 | `core-sandbox` | §7 · X-06 |
| S1 | Capacités et identifiants opaques | P · 27, 274, 289–294 | `core-policy` | §3 · F-C |
| S2 | Provenance et persistance du marquage | P · 221, 292–294, 456 | `core-policy` | §3 · X-02 |
| S3 | Assainissement AST et altérations | E · 431 | `core-intel` | §5 · X-02 |
| S4 | Ancrage des citations AST | P · 50, 68, 113 | `core-intel` | §5 · M-H |
| S5 | Runtime sans I/O et séparation des transports | E · 266–268, 289–300 | `core-napi` puis `core-rpc` | §3 · F-A, F-B, F-F |
| S6 | Autorisation unique et verrou local | E · 304–305, 391 | `core-policy` | §3 · F-C, F-D, W-E |
| S7 | Instantané Git immuable | E · 274, 399 | `core-intel` | §4 · X-01 |
| S8 | Filtrage des secrets et des sorties | P · 228, 306, 421 | `core-policy` | §3 · F-E, X-15 |
| S9 | Budgets de ressources | E · 276–283 | `core-policy` | §5 · X-04 |
| S10 | Empreinte des déclarations MCP | E · 430 | `core-intel` | §4 · X-05 |
| A1 | Sept obligations de couverture | E · 121–166 | `core-intel` et `core-policy` | §4 · C-A à C-F |
| A2 | Convergence des parcours d’alerte et IA | E · 386–392, 429 | `intake` et `core-intel` | §4 · W-E, X-05 |
| A3 | Filtre statique à zéro token | P · 65, 391, 401 | `core-policy` | §4 · W-A, X-05 |
| A4 | Index incrémental par contenu | E · 450 | `core-intel` | §4 · X-10 |
| A5 | Sandbox renforcée et copie temporaire | P · 26, 295, 454 | `core-sandbox` | §7 · X-09 |
| A6 | Contrôle réel de l’isolation | E · 454 | `core-sandbox` | §7 · X-09 |
| A7 | Oracle indépendant du programme testé | P · 100, 255, 476 | `core-sandbox` | §7 · E-D, V-E |
| A8 | Comparaison avant et après | E · 226–239 | `core-sandbox` | §7 · E-E, E-F |
| A9 | Isolation des pannes et circuit breaker | E · 455–457, 468 | `core-sandbox` | §7 · W-F |
| D1 | Matrice déterministe et origine | P · 322–355 | `core-policy` | §8 · V-A à V-J |
| D2 | Classements SARIF consultatifs | E · 123, 176 | `cli` | §8 · C-E |
| D3 | Journal atomique et reprise | P · 89–91, 245, 448 | `LedgerStore` | §10 · M-G, X-07 |
| D4 | Stockage adressé par contenu | E · 449 | `ArtifactStore` | §10 · E-B |
| D5 | Signature et audit indépendant | P · 243–246, 477 | `SealProvider` et lecteur | §9 · X-08, X-11 |
| D6 | Cœur hexagonal et pont minimal | P · 27, 268, 477–478 | `core-policy` et ponts | §2 · X-13 |
| D7 | Suivi planifié des changements | E · 383, 394–401 | `cli` et `notifier` | §11 · W-A, W-B, X-12 |
| D8 | Trois niveaux de remédiation | E · 407–415 | `core-policy` | §11 · W-C, X-12 |

<a id="sources"></a>

## Annexe B. Références techniques

Les normes définissent les formats et le comportement des composants. Le choix des priorités, les plafonds, les règles de verdict et les conditions de publication relèvent de la politique Lynceus.

| Domaine | Références de conception |
|---|---|
| Import et projection | [SARIF 2.1.0, notamment §3.27.23](https://docs.oasis-open.org/sarif/sarif/v2.1.0/os/sarif-v2.1.0-os.html) · [Schéma OSV](https://ossf.github.io/osv-schema/) |
| Versions | [SemVer 2.0.0](https://semver.org/) · [Spécification PyPA des versions](https://packaging.python.org/en/latest/specifications/version-specifiers/) |
| Instantané et syntaxe | [Git archive et ses attributs](https://git-scm.com/docs/git-archive) · [Tree-sitter](https://tree-sitter.github.io/tree-sitter/) · [Déclarations des outils MCP](https://modelcontextprotocol.io/specification/2025-11-25/server/tools) |
| Isolation | [Réseau Docker none](https://docs.docker.com/engine/network/drivers/none/) · [Montages et sous-montages](https://docs.docker.com/engine/storage/bind-mounts/) · [Options de sécurité du conteneur](https://docs.docker.com/reference/cli/docker/container/run/) |
| Durabilité | [SQLite WAL](https://www.sqlite.org/wal.html) · [PRAGMA synchronous](https://www.sqlite.org/pragma.html#pragma_synchronous) · [Résolution des conflits et REPLACE](https://www.sqlite.org/lang_conflict.html) |
| Preuves | [RFC 8785 · JCS](https://www.rfc-editor.org/rfc/rfc8785.html) · [RFC 8032 · Ed25519](https://www.rfc-editor.org/rfc/rfc8032.html) · [RFC 3161 · horodatage indépendant](https://www.rfc-editor.org/rfc/rfc3161.html) |
