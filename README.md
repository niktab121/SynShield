# SynShield

SynShield est un projet de supervision et de mitigation réseau orienté détection de flooding SYN, avec tableau de bord Flask, journalisation locale et actions de blocage automatique.

## Fonctionnalités

- Détection de trafic suspect et de floods SYN à partir de seuils configurables.
- Mitigation automatique avec blocage, déblocage et liste blanche.
- Tableau de bord web intégré pour suivre les alertes, attaques et actions de défense.
- Base SQLite locale pour conserver les événements et l’historique.
- Notifications e-mail et webhook.
- Mode ARP spoof / MITM pour l’observation du trafic selon la configuration réseau.

## Prérequis

- Linux avec `systemd`.
- Python 3 et `pip`.
- Droits administrateur pour l’installation, les paquets réseau et les capacités système.
- Outils système utilisés par le projet: `fping`, `nmap`, `iptables`, `iproute2`, `net-tools`.

## Installation rapide

Le script d’installation prépare les dépendances, crée les dossiers nécessaires, initialise une base propre et installe le service `systemd`.

```bash
sudo bash scripts/install.sh
```

Le service installe alors l’exécution via `scripts/synshield_launcher.py`.

## Démarrage et arrêt

Après installation:

```bash
sudo systemctl start synshield
sudo systemctl stop synshield
sudo systemctl restart synshield
sudo systemctl status synshield
```

Logs en direct:

```bash
journalctl -u synshield -f
```

Le tableau de bord est disponible par défaut sur:

```text
http://localhost:5000
```

## Configuration

La configuration utilisée au démarrage est copiée depuis `config/config.default.json` vers `config.json` si le fichier racine n’existe pas encore.

Fichiers importants:

- `config/config.default.json`: base de configuration versionnée.
- `config.json`: configuration locale réellement utilisée par l’installation.
- `config/whitelist.txt`: adresses ou hôtes autorisés.

Points à personnaliser en priorité:

- `detection.interface` et `detection.port`.
- `detection.thresholds.*` pour adapter la sensibilité.
- `mitigation.block_type` et `mitigation.auto_block`.
- `notifications.email.*` si tu veux activer l’envoi de mails.
- `dashboard.secret_key` avant une utilisation en production.
- `arp_spoof.gateway_ip` si le mode ARP spoof doit être utilisé.


### Attention sécurité

Le fichier de configuration par défaut doit être considéré comme un exemple de départ. Avant publication ou déploiement, remplace toujours les valeurs sensibles par des secrets externes ou des variables d’environnement.

### Champs sensibles — à remplacer AVANT déploiement

- `notifications.email.smtp_server` — serveur SMTP (ex. `smtp.example.com`).
- `notifications.email.from` — adresse d'envoi (ex. `alerts@example.com`).
- `notifications.email.password` — mot de passe SMTP (NE PAS COMMITTER dans le dépôt).
- `notifications.email.to` — liste des destinataires.
- `dashboard.secret_key` — clé Flask pour sessions (générer avec `openssl rand -hex 32` ou `python3 -c "import secrets; print(secrets.token_hex(32))"`).
- `database.path` — chemin vers la base locale (ne pas committer le fichier de base).

Recommandations:

- Ne remplis ces champs que dans `config.json` local (copie de `config/config.default.json`) et n'ajoute jamais `config.json` au dépôt.
- Garde `notifications.email.enabled` sur `false` dans `config.default.json` et active-la uniquement dans ta copie locale après avoir configuré le SMTP.
- Pour la gestion des secrets en production, préfère un gestionnaire de secrets ou des variables d'environnement plutôt que de stocker des mots de passe dans `config.json`.

Ajoute au dépôt (si absent) un fichier `.gitignore` contenant au minimum:

```
config.json
data/siem.db
logs/
reports/
.pytest_cache/
syn/
```

Cela évitera de pousser par erreur des données locales ou des secrets.

## Base de données et logs

- Base SQLite locale: `data/siem.db`
- Logs principaux: `logs/detection.log`
- Sauvegardes: `data/backups/`

Ces fichiers sont générés à l’exécution et ne sont pas destinés à être versionnés tels quels.

## Structure du projet

- `src/`: moteur de détection et modules principaux.
- `dashboard/`: application web Flask.
- `scripts/`: installation, démarrage, arrêt, maintenance.
- `config/`: configuration par défaut et liste blanche.
- `docs/`: documentation projet.
- `systemd/`: unité de service.

## Désinstallation

Si le script d’installation a été utilisé, la désinstallation se fait via le script prévu à cet effet:

```bash
sudo bash /etc/synshield/uninstall.sh
```

## Développement

Installation des dépendances Python:

```bash
pip3 install -r requirements.txt
```

Lancement du moteur en développement:

```bash
sudo python3 -m src.main
```

Lancement du dashboard en développement:

```bash
sudo python3 dashboard/app.py
```

## Licence

Voir le fichier `LICENSE`.

## Déploiement (installation sur une machine)

Suivre ces étapes pour déployer SynShield sur une machine Linux (recommandé : Ubuntu/Debian).

1) Installation automatique (méthode recommandée)

```bash
sudo bash scripts/install.sh
```

Le script : installe les paquets système, installe les dépendances Python, crée les dossiers `logs/`, `data/`, `reports/`, initialise une base propre et installe l’unité `systemd`.

2) Configuration locale

- Copier le modèle de configuration :

```bash
cp config/config.default.json config.json
```

- Éditer `config.json` et vérifier/mettre à jour :
	- `detection.interface` (laisser vide pour auto-détection ou indiquer `eth0`, `wlan0`).
	- `detection.thresholds` (calibrer `syn_count`, `time_window`, etc.).
	- `mitigation.auto_block` (laisser `false` tant que tu n'as pas testé).
	- `notifications.email.*` (remplir `smtp_server`, `from`, `to`, `password` si tu actives `email.enabled`).
	- `dashboard.secret_key` — générer une clé sûre :

```bash
python3 -c "import secrets; print(secrets.token_hex(32))" > /tmp/secret && cat /tmp/secret
```

3) Permission réseau

Le script `install.sh` applique les capacités réseau au binaire Python. Si tu l'installes manuellement, donne les capacités à `python3` :

```bash
sudo setcap cap_net_raw,cap_net_admin+eip "$(readlink -f "$(which python3)")"
```

4) Initialiser la base et dossiers (si pas fait par le script)

```bash
mkdir -p logs data/backups reports
rm -f data/siem.db
```

5) Lancer SynShield

- Via systemd (après `install.sh`) :

```bash
sudo systemctl start synshield
sudo systemctl status synshield
```

- Manuellement (exécute le détecteur + dashboard) :

```bash
sudo python3 scripts/synshield_launcher.py
```

6) Vérifications et logs

- Voir les logs système : `journalctl -u synshield -f`.
- Logs locaux : `tail -F logs/detection.log`.

7) Points de vigilance

- Ne jamais committer `config.json` contenant des secrets. Garde les valeurs sensibles uniquement dans ta copie locale.
- Teste les seuils en local (mode debug) avant d'activer `mitigation.auto_block`.
- ARP spoofing est dangereux et peut perturber un réseau : n'active `arp_spoof.enabled` que si tu sais ce que tu fais.

8) Sauvegarde et maintenance

- Les sauvegardes automatiques de la base sont contrôlées par `database.backup_enabled` et `database.backup_interval`.
- Pour forcer une réinitialisation de la base :

```bash
sudo systemctl stop synshield
rm -f data/siem.db
sudo systemctl start synshield
```

Si tu veux que je crée un fichier `.gitignore` et un exemple concret de `config.json` (avec placeholders), dis-le et je l'ajoute.
