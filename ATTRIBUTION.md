---

## 👥 1. Identification de l'Équipe & Rôles

* **Établissement :** École Supérieure des Communications de Tunis (SUP'COM)
* **Année universitaire :** 2026–2027
* **Groupe :** [5]
* **Nom de l'Application Métier :** [Ex: TraceIT]

### Membres de l'équipe :
1. **[Ben Hmida Nour]** - Email : `nour.benhmida@supcom.tn` - Rôle principal : [Dev Backend Jakarta EE / Module Stéganographie et authentification]
2. **[Chabchoub Taha Nour]** - Email : `tahanour.chabchoub@supcom.tn` - Rôle principal : [Dev Frontend PWA / Module Watermarking et journalisation]
3. **[Chtourou Wajd]** - Email : `wajd.chtourou@supcom.tn` - Rôle principal : [Module Fingerprinting / Persistance et déploiement]

---

## 📜 2. Déclaration d'Intégrité et d'Anti-Plagiat

Par la présente, nous certifions sur l'honneur que :
* L'architecture, la conception logicielle et l'implémentation métier de cette application sont le fruit de notre propre travail d'équipe.
* Aucun copier-coller de code, de diagrammes ou de documentations provenant d'un autre groupe de l'atelier n'a été effectué.
* Toute source externe (bibliothèques open-source, articles de recherche, documentation WildFly/Jakarta EE) a été correctement citée dans la documentation technique.

---

## 🤖 3. Déclaration de l'Usage des Intelligences Artificielles (IA)

Conformément aux directives de l'atelier, l'usage de l'IA (ChatGPT, Claude, GitHub Copilot, etc.) est autorisé exclusivement comme **assistant à la réflexion, à la structuration ou au débogage**, et non comme substitut à la production intellectuelle.

### 📊 Tableau de transparence IA (À compléter obligatoirement)

| Composant / Phase | IA utilisée (Nom/Version) | Pourcentage estimé de contenu généré | Rôle précis de l'IA & Prompts clés utilisés |
| :--- | :--- | :--- | :--- |
| **Phase 1 : Exigences (SRE)** | [Claude 5.5 Sonnet] | [70%] | *Compréhension des termes clés du projet, avoir des exemples d'idée pour la steganographie,watermarking et le fingerprinting pour comprendre profondement et se fixer sur une idée qui combine les 3 piliers + géneration de la structure des documents pour les modifier selon notre idée et l'adapter à ce qu'on pense."* |
| **Phase 2 : Amélioration des cahiers de charge et du recueil des besoins + version1 cahier conceptuel** | [Claude 5.5 Sonnet] | [75%] | *developper les fonctionalités de l'application, algorithmes adéquats et les fonctionalités correspondantes * |
| **Développement Backend** | [Aucun] | [0%] | *à completer * |
| **Moteur de Dissimulation (membre C, sprint 1–3)** | [Claude Code – Claude Opus 5.5] | [≈ 95 % du code et des tests] | *Génération du code et des tests de `traceit-hiding`, `traceit-bench`, de l'implémentation `SigningService` (Ed25519, JCS, certificat) et de l'outil `tools/verify-certificate`, à partir de la roadmap v2 (tâches C-S1.1 à C-S3.3). Les paramètres (Δ des deux couches, seuil Tardos) ont été choisis par mesure. Détail et vérifications : journal 3.1 ci-dessous.* |

### 🛠️ Exemple de Prompt Clé (Le plus significatif utilisé par l'équipe) :
> *"donner d'autres exemples d'idée qui assure la la stéganographiele watermarking  le fingerprinting"*

### 3.1 Journal d'attribution par pull request (code assisté par IA)

| Date | Module et fichiers | Outil IA | Rôle de l'IA | Vérifications de sécurité faites | Relecteur |
| :--- | :--- | :--- | :--- | :--- | :--- |
| 01/12/2026 | `traceit-hiding` : `sanitize/*` (garde-fou anti-bombe), `bulkhead/*` | Claude Code (Claude Opus 5.5) | Code et tests générés | Tests automatisés : bombe 20 000², polyglottes PNG+ZIP et JPEG+PHP, JPEG renommé, PNG/JPEG tronqués, CRC faux, EXIF supprimé, rafale de 50 requêtes, fuite de permis. Relecture humaine : *(à compléter)* | *(à compléter)* |
| 01/12/2026 | `traceit-hiding` : `watermark/*` (DCT + QIM + BCH(127,64) + CRC-16), `quality/*`, `seal/*`, `stego/*`, `util/*` | Claude Code (Claude Opus 5.5) | Code et tests générés ; paramètres ajustés par mesure | BCH testé jusqu'à 10 erreurs ; sceau cassé par tout bit modifié ; GCM refuse la mauvaise clé. Relecture humaine : *(à compléter)* | *(à compléter)* |
| 02/12/2026 | `traceit-hiding` : mise en conformité avec le cahier des charges, le recueil des besoins et le cahier conceptuel (couche unique (2,3) Δ = 24, `PerceptualHash`, `Registration` avec compensation de gain, `VisiblePreview`, HKDF `javax.crypto.KDF`, limites SEC-STEG-02 et SEC-FICH-05) | Claude Code (Claude Opus 5.5) | Relecture des documents de l'équipe, correction de la conception, code et tests générés | Banc 30 images × 10 clés × 9 attaques via le flux D : 100 % de récupération, 0 faux positif sur 300, PSNR min. 46,8 dB, SSIM moyen 0,987 ; bug de sélection d'offset trouvé et corrigé (JPEG 80–90) ; limite RA-01 mesurée et documentée. Relecture humaine : *(à compléter)* | *(à compléter)* |
| 01/12/2026 | `traceit-crypto` : `signing/*` (Ed25519, JCS RFC 8785, certificat) ; `tools/verify-certificate` | Claude Code (Claude Opus 5.5) | Code et tests générés | Vecteurs RFC 8032 (tests 1 et 2), exemples RFC 8785 et 19 vecteurs de nombres recoupés avec Python, graine effacée après usage, vérificateur hors ligne testé en sous-processus (VALID / INVALID). Relecture humaine : *(à compléter)* | *(à compléter)* |
| 01/12/2026 | `traceit-bench` (banc, `tardos/tardos_sim.py`), `.github/workflows/bench.yml`, `traceit-hiding/README.md` | Claude Code (Claude Opus 5.5) | Code, simulation et documentation générés | Seuil Tardos validé sur un jeu de contrôle séparé ; constat documenté : ε1 = 10⁻³ par utilisateur accuse un innocent dans ≈ 9 % des campagnes. Relecture humaine : *(à compléter)* | *(à compléter)* |

Parties écrites sans IA : aucune pour ces fichiers. Chaque membre doit pouvoir expliquer ce code à la soutenance (voir `traceit-hiding/README.md`, section 12).


---

## ✍️ 4. Signatures des membres
En inscrivant votre nom ci-dessous dans le commit de validation, vous signez électroniquement ce document et vous engagez sur l'exactitude des informations fournies.

* **[Ben Hmida Nour]** : [Engagée / 11/11/2026]
* **[Chabchoub Taha Nour]** : [Engagé / 11/11/22026]
* **[Chtourou Wajd]** : [Engagée / 11/112026]
| 08/12/2026 | traceit-audit: AuditService.recordIndependent | Claude | Wording of the default method and its Javadoc | Existing AuditContractTest still passes, change reviewed by hand | wajd |
| 08/12/2026 | traceit-audit: HashChain, HashChainTest | Claude | Canonical encoding and first draft of the tests | Read line by line, 8 unit tests incl. field-boundary, microsecond and IP cases, re-derived the encoding by hand | wajd |
| 08/12/2026 | traceit-audit: V1__audit.sql, AuditRepository, ChainVerifier, AuditChainIT; deploy/postgres/01-roles.sql; CI integration job | Claude | Draft of the migration, JDBC code, tests and CI job | Ran 4 integration tests on a real PostgreSQL, checked privileges and triggers with psql, read all files, gitleaks | wajd |
| 08/12/2026 | traceit-audit: Checkpoint, CheckpointService, CheckpointSigner, AuditCheckpointIT | Claude | Draft of the checkpoint file format and tests | 2 integration tests (deleted tail, forged signature) on a real PostgreSQL, read all files | wajd |
