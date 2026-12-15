#!/usr/bin/env bash
# Kodimans Server Panel — Ein-Befehl-Installation (Ubuntu 24.04, systemd, nginx)
#
#   sudo ./packaging/install.sh                 # führt durch alle Fragen
#   curl -fsSL https://kodiman1402.github.io/kodimans-panel-apt/install.sh | sudo bash
#
# Der Lauf macht der Reihe nach:
#   1. prüft das System (root, systemd, Ubuntu >= 24.04, amd64 oder arm64, Terminal)
#   2. erfragt, was gebraucht wird: Erreichbarkeit (HTTP / Let's Encrypt /
#      eigenes Zertifikat), Domain, Zusatzpakete, Firewall, Timer, Zeitzone
#   3. trägt das signierte APT-Repository ein — der Fingerprint des geladenen
#      Schlüssels wird mit dem erwarteten verglichen, sonst Abbruch
#   4. installiert kodimans-panel und die gewählten Zusatzpakete
#   5. legt den nginx-Vhost für die Oberfläche an, prüft `nginx -t` (und stellt
#      bei einem Fehler die vorherige Fassung wieder her), lädt nginx
#   6. holt auf Wunsch ein Let's-Encrypt-Zertifikat (certbot) und legt einen
#      Erneuerungs-Hook an, der die Dateien unter /etc/kodimans-panel/tls erneuert
#   7. richtet ufw-Regeln und die Timer ein und prüft zum Schluss /healthz
#
# Was der Lauf bewusst NICHT tut: kein Konto anlegen, kein Passwort setzen,
# niemanden in eine Gruppe schreiben, `panelctl account password` nie aufrufen.
# Das erste Konto entsteht im Browser unter /setup — dort, wo der Betreiber es
# sieht. `panelctl account password` verlangt ohnehin ein Terminal oder --yes;
# dieses Skript ruft es nicht auf.
#
# Optionen — mit --yes gilt der genannte Wert, sonst die Vorgabe in Klammern:
#   --mode http|letsencrypt|cert  Erreichbarkeit der Oberfläche (erkannt)
#   --domain NAME                 Domain der Oberfläche (Pflicht bei letsencrypt)
#   --email ADRESSE               Let's-Encrypt-Konto (nur bei letsencrypt)
#   --cert PFAD --key PFAD        vorhandenes Zertifikat (bei --mode cert)
#   --extras LISTE                php,mariadb,docker,fail2ban (leer = keine)
#   --timers LISTE                backup,cert (leer = keine)
#   --timezone ZONE               z. B. Europe/Berlin (leer = unverändert)
#   --acme / --no-acme            acme_email in panel.toml setzen (Vorgabe: ja,
#                                 sobald eine E-Mail bekannt ist)
#   --replace-vhost               einen angepassten UI-Vhost durch die Vorlage
#                                 ersetzen (Sicherung wird angelegt; sonst wird
#                                 gefragt und die Vorgabe ist "behalten")
#   --no-ufw                      Firewall nicht anfassen
#   --yes, -y                     nicht interaktiv, alle Fragen mit Vorgabe
#   --dry-run                     jeden Schritt zeigen, nichts schreiben
#   --help, -h                    diese Hilfe
#
# Exit-Codes: 0 fertig, 1 vom Betreiber abgebrochen, 2 Voraussetzung fehlt,
# 3 ein Schritt ist gescheitert (die Ausgabe nennt welcher).
set -euo pipefail

# Repository und Schlüssel: eine Quelle für beides, damit nicht zwei Wahrheiten
# entstehen. PANEL_REPO_URL überschreibt sie (Spiegel, Testlauf gegen file://).
repo_url=${PANEL_REPO_URL:-https://kodiman1402.github.io/kodimans-panel-apt}
key_url="$repo_url/kodimans-panel-archive.asc"
# Der Fingerprint steht auch in docs/INSTALL-UBUNTU.md und auf der Startseite
# des Repositorys. Ein anderer heißt: nicht dieses Repository.
key_fpr_expected=84E59B6FC4ABC13A66E6877638D2F1971AF657DF
keyring=/usr/share/keyrings/kodimans-panel-archive.asc
sources=/etc/apt/sources.list.d/kodimans-panel.list

toml=/etc/kodimans/panel.toml
vhost=/etc/nginx/sites-available/kodimans-panel-ui
vhost_link=/etc/nginx/sites-enabled/kodimans-panel-ui
tls_dir=/etc/kodimans-panel/tls
examples=/usr/share/kodimans-panel/examples
mode=""
domain=""
email=""
cert_file=""
key_file=""
extras=""
timers=""
timezone=""
acme=""
ufw="ask"
replace_vhost=0
assume_yes=0
dry_run=0
interactive=0

say() { printf '%s\n' "$*"; }
note() { printf '   %s\n' "$*"; }
warn() { printf '   ! %s\n' "$*" >&2; }
step() { printf '\n\033[1m== %s\033[0m\n' "$*"; }
die() {
  printf '\nFehler: %s\n' "$*" >&2
  exit 3
}
refuse() {
  printf '\nAbbruch: %s\n' "$*" >&2
  exit 2
}

usage() {
  # Der Kopfkommentar ist die Hilfe: so kann sie nicht von den Optionen
  # abweichen, ohne dass es auffällt.
  sed -n '2,/^set -euo/p' "$0" | sed -e 's/^# \{0,1\}//' -e '/^set -euo/d'
}

# Jeder schreibende Aufruf geht durch run(); damit ist --dry-run eine einzige
# Bedingung und nicht in jedem Schritt eine eigene. Die Ausgabe wird nur dann
# maskiert, wenn ein Argument es nötig hat (`=` und `:` bleiben lesbar).
run() {
  if [ "$dry_run" -eq 1 ]; then
    local arg shown=""
    for arg in "$@"; do
      if [[ ! $arg =~ ^[A-Za-z0-9_.:/=,@%+-]+$ ]]; then
        if [[ $arg == *"'"* ]]; then
          printf -v arg '%q' "$arg"
        else
          arg="'$arg'"
        fi
      fi
      shown="$shown $arg"
    done
    printf '   +%s\n' "$shown"
    return 0
  fi
  "$@"
}
# Fragt nur, wenn ein Mensch davorsitzt und nicht --yes gesagt wurde.
asks() { [ "$interactive" -eq 1 ] && [ "$assume_yes" -eq 0 ]; }
# apt-get update: im Trockenlauf nur angekündigt, sonst leise. Die Ausgabe wird
# erst gezeigt, wenn der Lauf scheitert — sonst steht zwischen den Fragen ein
# Bildschirm voller „Ign:/OK:"-Zeilen.
apt_update() {
  local out
  if [ "$dry_run" -eq 1 ]; then
    note "apt-get update"
    return 0
  fi
  if ! out=$(apt-get update -q 2>&1); then
    printf '%s\n' "$out" >&2
    die "apt-get update ist gescheitert — Netz, Uhrzeit und Quellen prüfen"
  fi
}

ask() { # ask VAR "Frage" [Vorgabe]
  local __var=$1 __prompt=$2 __value=${3:-} __answer=""
  if asks; then
    if [ -n "$__value" ]; then
      printf '%s [%s]: ' "$__prompt" "$__value"
    else
      printf '%s: ' "$__prompt"
    fi
    read -r -u 3 __answer || refuse "Terminaleingabe abgebrochen"
    if [ -n "$__answer" ]; then
      __value=$__answer
    fi
  fi
  printf -v "$__var" '%s' "$__value"
}

ask_yes() { # ask_yes VAR "Frage" y|n
  local __var=$1 __prompt=$2 __value=${3:-n} __answer="" __hint=j/n
  case $__value in
    y) __hint='J/n' ;;
    *) __hint='j/N' ;;
  esac
  if asks; then
    printf '%s [%s]: ' "$__prompt" "$__hint"
    read -r -u 3 __answer || refuse "Terminaleingabe abgebrochen"
    case ${__answer:-} in
      '') ;;
      j | J | ja | Ja | JA | y | Y | yes | Yes) __value=y ;;
      *) __value=n ;;
    esac
  fi
  printf -v "$__var" '%s' "$__value"
}

choose() { # choose VAR "Frage" "a|b|c" Vorgabe
  local __var=$1 __prompt=$2 __options=$3 __value=${4:-} __answer="" __i=1 __opt=""
  local -a __all=()
  IFS='|' read -r -a __all <<<"$__options"
  if asks; then
    say "$__prompt"
    for __opt in "${__all[@]}"; do
      printf '   %d) %s\n' "$__i" "$__opt"
      __i=$((__i + 1))
    done
    printf '   Auswahl [%s]: ' "$__value"
    read -r -u 3 __answer || refuse "Terminaleingabe abgebrochen"
    if [ -n "$__answer" ]; then
      if [[ $__answer =~ ^[0-9]+$ ]] && [ "$__answer" -ge 1 ] && [ "$__answer" -le "${#__all[@]}" ]; then
        __value=${__all[$((__answer - 1))]}
      else
        __value=$__answer
      fi
    fi
  fi
  case "|$__options|" in
    *"|$__value|"*) ;;
    *) die "unbekannte Auswahl '$__value' (erlaubt: $__options)" ;;
  esac
  printf -v "$__var" '%s' "$__value"
}

in_list() { # in_list WERT "a,b,c"
  case ",${2:-}," in
    *",$1,"*) return 0 ;;
    *) return 1 ;;
  esac
}

ask_list() { # ask_list VAR "Frage" "a,b,c" [Vorgabe]
  local __var=$1 __prompt=$2 __items=$3 __default=${4:-} __answer="" __tok="" __item=""
  local __out="" __selected="" __i=1 __mark=""
  local -a __all=() __tokens=()
  IFS=',' read -r -a __all <<<"$__items"
  __answer=$__default
  if asks; then
    say "$__prompt"
    for __item in "${__all[@]}"; do
      __mark=' '
      in_list "$__item" "$__default" && __mark='x'
      printf '   %d) [%s] %s\n' "$__i" "$__mark" "$__item"
      __i=$((__i + 1))
    done
    printf '   Nummern oder Namen, kommagetrennt, "-" für keine [%s]: ' "${__default:--}"
    read -r -u 3 __answer || refuse "Terminaleingabe abgebrochen"
    if [ -z "$__answer" ]; then
      __answer=$__default
    fi
  fi
  if [ "$__answer" != '-' ] && [ "$__answer" != 'keine' ]; then
    IFS=',' read -r -a __tokens <<<"$__answer"
    for __tok in "${__tokens[@]}"; do
      __tok=${__tok// /}
      [ -n "$__tok" ] || continue
      if [[ $__tok =~ ^[0-9]+$ ]]; then
        if [ "$__tok" -ge 1 ] && [ "$__tok" -le "${#__all[@]}" ]; then
          __tok=${__all[$((__tok - 1))]}
        else
          die "unbekannte Nummer '$__tok' (erlaubt: 1-${#__all[@]})"
        fi
      fi
      in_list "$__tok" "$__items" || die "unbekannte Auswahl '$__tok' (erlaubt: $__items)"
      in_list "$__tok" "$__selected" || __selected="${__selected:+$__selected,}$__tok"
    done
  fi
  # Kanonische Reihenfolge: was in --items zuerst steht, steht auch hier zuerst.
  for __item in "${__all[@]}"; do
    in_list "$__item" "$__selected" && __out="${__out:+$__out,}$__item"
  done
  printf -v "$__var" '%s' "$__out"
}

valid_domain() {
  local name=$1
  [ ${#name} -le 253 ] || return 1
  [[ $name =~ ^([a-z0-9]([a-z0-9-]*[a-z0-9])?\.)+[a-z]{2,}$ ]]
}

valid_email() {
  [[ $1 =~ ^[^@[:space:]]+@[^@[:space:]]+\.[a-zA-Z]{2,}$ ]]
}

parse_args() {
  extras_given=0
  timers_given=0
  timezone_given=0
  while [ $# -gt 0 ]; do
    case $1 in
      --mode)
        mode=${2:?--mode braucht einen Wert (http|letsencrypt|cert)}
        shift 2
        ;;
      --domain)
        domain=${2:?--domain braucht einen Namen}
        shift 2
        ;;
      --email)
        email=${2:?--email braucht eine Adresse}
        shift 2
        ;;
      --cert)
        cert_file=${2:?--cert braucht einen Pfad}
        shift 2
        ;;
      --key)
        key_file=${2:?--key braucht einen Pfad}
        shift 2
        ;;
      --extras | --timers | --timezone)
        # Eine leere Liste ist ein gültiger Wert ("--timers """ = keine Timer),
        # deshalb hier kein ${2:?} — das würde den leeren Wert als fehlend lesen.
        if [ $# -lt 2 ]; then
          printf -- '%s braucht einen Wert (leer als "" übergeben)\n' "$1" >&2
          exit 2
        fi
        case $1 in
          --extras)
            extras=${2-}
            extras_given=1
            ;;
          --timers)
            timers=${2-}
            timers_given=1
            ;;
          *)
            timezone=${2-}
            timezone_given=1
            ;;
        esac
        shift 2
        ;;
      --acme)
        acme=y
        shift
        ;;
      --no-acme)
        acme=n
        shift
        ;;
      --no-ufw)
        ufw=n
        shift
        ;;
      --replace-vhost)
        replace_vhost=1
        shift
        ;;
      --yes | -y)
        assume_yes=1
        shift
        ;;
      --dry-run)
        dry_run=1
        shift
        ;;
      --help | -h)
        usage
        exit 0
        ;;
      *)
        printf 'unbekannte Angabe: %s (siehe --help)\n' "$1" >&2
        exit 2
        ;;
    esac
  done
  case $mode in
    '' | http | letsencrypt | cert) ;;
    *) refuse "--mode '$mode' ist unbekannt (http|letsencrypt|cert)" ;;
  esac
}

dpkg_status_ok() { dpkg-query -W -f='${Status}' "$1" 2>/dev/null | grep -q 'ok installed'; }
pkg_installed() { dpkg_status_ok "$1"; }
pkg_version() { dpkg-query -W -f='${Version}' "$1" 2>/dev/null || true; }

current_timezone() { timedatectl show -p Timezone --value 2>/dev/null || say '?'; }
tls_files_present() { [ -s "$tls_dir/fullchain.pem" ] && [ -s "$tls_dir/privkey.pem" ]; }
vhost_is_tls() { [ -f "$vhost" ] && grep -q 'listen 443' "$vhost"; }
ufw_active() { command -v ufw >/dev/null 2>&1 && ufw status 2>/dev/null | grep -q '^Status: active'; }

# Was steht schon? Ein zweiter Lauf soll die vorhandene Konfiguration behalten,
# nicht auf HTTP zurückfallen.
detected_mode() {
  if vhost_is_tls || tls_files_present; then
    say cert
  else
    say http
  fi
}

preflight() {
  step "System prüfen"

  if [ "$dry_run" -eq 0 ]; then
    [ "$(id -u)" -eq 0 ] || refuse "bitte als root starten: sudo $0"
  else
    note "--dry-run: root wird nicht geprüft und nichts geschrieben"
  fi

  command -v systemctl >/dev/null 2>&1 \
    || refuse "systemd fehlt — Paket, Units und Timer setzen es voraus"
  [ -r /etc/os-release ] || refuse "/etc/os-release fehlt — kein unterstütztes System"

  # Fragen kommen vom Terminal, auch wenn das Skript aus einer Pipe kommt
  # (`curl … | sudo bash`): stdin ist dann die Pipe und könnte nichts
  # beantworten. Ohne Terminal bleibt nur --yes.
  if [ ! -t 3 ] && [ "$assume_yes" -eq 0 ] && [ -r /dev/tty ]; then
    note "Fragen kommen vom Terminal, die Pipe liefert nur das Skript"
    exec 3</dev/tty || refuse "kein Terminal für die Fragen — mit --yes starten"
  fi
  if [ -t 3 ]; then
    interactive=1
  fi
  if [ "$interactive" -eq 0 ] && [ "$assume_yes" -eq 0 ]; then
    refuse "kein Terminal für die Fragen — mit --yes und den nötigen Angaben starten,
   z. B. --mode letsencrypt --domain panel.example.com --email du@example.com --yes"
  fi

  # shellcheck source=/dev/null
  . /etc/os-release
  local id=${ID:-unbekannt} ver=${VERSION_ID:-0}
  note "$PRETTY_NAME"
  case $id in
    ubuntu)
      dpkg --compare-versions "$ver" ge 24.04 \
        || refuse "Ubuntu $ver ist zu alt: das Paket ist gegen Ubuntu 24.04 gebaut und
   braucht glibc 2.39 (im .deb als GLIBC_2.39 sichtbar). Ältere Systeme scheitern
   beim Start mit 'GLIBC_2.39 not found'. Aus dem Quelltext bauen:
   docs/INSTALL-UBUNTU.md §2 'Selbst bauen'."
      ;;
    debian)
      dpkg --compare-versions "$ver" ge 13 \
        || refuse "Debian $ver ist zu alt (glibc < 2.39, das Paket braucht 2.39).
   Aus dem Quelltext bauen: docs/INSTALL-UBUNTU.md §2 'Selbst bauen'."
      ;;
    *)
      refuse "Distribution '$id' wird nicht unterstützt — das Paket ist für Ubuntu 24.04
   gebaut. Vorgehen für andere Systeme: docs/INSTALL-UBUNTU.md §2 'Selbst bauen'."
      ;;
  esac

  local arch
  arch=$(dpkg --print-architecture 2>/dev/null || say unbekannt)
  note "Architektur $arch"
  case $arch in
    amd64 | arm64) ;;
    *) refuse "Architektur '$arch' wird nicht unterstützt (nur amd64 oder arm64)" ;;
  esac

  local -a missing=()
  local tool
  for tool in curl gpg install; do
    command -v "$tool" >/dev/null 2>&1 || missing+=("$tool")
  done
  if [ ${#missing[@]} -gt 0 ]; then
    note "fehlende Werkzeuge: ${missing[*]} (kommen mit ca-certificates/curl/gnupg/coreutils)"
  fi

  if pkg_installed kodimans-panel; then
    note "kodimans-panel $(pkg_version kodimans-panel) ist bereits installiert — der Lauf aktualisiert und ergänzt"
  else
    note "kodimans-panel ist noch nicht installiert"
  fi
}

collect() {
  step "Was soll installiert werden?"

  if [ -z "$mode" ]; then
    local options detected default_long opt
    local -a opts=()
    options="http — nur HTTP auf Port 80 (Test, LAN, hinter eigenem Proxy)|letsencrypt — HTTPS mit Let's Encrypt (Domain nötig, Port 80 kurz belegt)|cert — HTTPS mit eigenem oder schon vorhandenem Zertifikat"
    IFS='|' read -r -a opts <<<"$options"
    detected=$(detected_mode)
    default_long=${opts[0]}
    for opt in "${opts[@]}"; do
      if [ "${opt%% *}" = "$detected" ]; then
        default_long=$opt
      fi
    done
    choose mode "Wie soll die Oberfläche erreichbar sein?" "$options" "$default_long"
    mode=${mode%% *}
  fi
  note "Erreichbarkeit: $mode"

  case $mode in
    letsencrypt)
      if [ -z "$domain" ]; then
        ask domain "Domain der Oberfläche (A-Record muss auf diesen Server zeigen)" ""
      fi
      [ -n "$domain" ] || refuse "--mode letsencrypt braucht --domain (ohne Namen kein Zertifikat)"
      valid_domain "$domain" || die "'$domain' ist keine gültige Domain (klein, ohne Schema, ohne Pfad)"
      if [ -z "$email" ]; then
        ask email "E-Mail für das Let's-Encrypt-Konto" ""
      fi
      [ -n "$email" ] || refuse "--mode letsencrypt braucht --email"
      valid_email "$email" || die "'$email' sieht nicht wie eine E-Mail-Adresse aus"
      if [ -f "/etc/letsencrypt/live/$domain/fullchain.pem" ] && ! asks; then
        note "vorhandenes certbot-Zertifikat für $domain wird weiterverwendet (keine neue Bestellung nötig)"
      fi
      ;;
    cert)
      if [ -n "$domain" ]; then
        valid_domain "$domain" || die "'$domain' ist keine gültige Domain"
      fi
      if [ -n "$cert_file" ] || [ -n "$key_file" ]; then
        if [ -z "$cert_file" ] || [ -z "$key_file" ]; then
          die "--cert und --key gehören zusammen"
        fi
        [ -r "$cert_file" ] || die "Zertifikat '$cert_file' ist nicht lesbar"
        [ -r "$key_file" ] || die "Schlüssel '$key_file' ist nicht lesbar"
      elif ! tls_files_present; then
        refuse "--mode cert braucht --cert/--key oder vorhandene Dateien unter $tls_dir"
      else
        note "vorhandenes Zertifikat unter $tls_dir wird behalten"
      fi
      ;;
  esac

  if [ "$extras_given" -eq 0 ]; then
    local d_extras="" entry
    for entry in php mariadb docker fail2ban; do
      case $entry in
        php)
          if pkg_installed php-fpm; then
            d_extras="${d_extras:+$d_extras,}php"
          fi
          ;;
        mariadb)
          if pkg_installed mariadb-server; then
            d_extras="${d_extras:+$d_extras,}mariadb"
          fi
          ;;
        docker)
          if pkg_installed docker.io || pkg_installed docker-ce; then
            d_extras="${d_extras:+$d_extras,}docker"
          fi
          ;;
        fail2ban)
          if pkg_installed fail2ban; then
            d_extras="${d_extras:+$d_extras,}fail2ban"
          fi
          ;;
      esac
    done
    ask_list extras "Zusatzpakete mitinstallieren? (php = php-fpm, mariadb = Datenbanken, docker = Container, fail2ban = Login-Bremse)" \
      "php,mariadb,docker,fail2ban" "$d_extras"
  fi

  if [ "$timers_given" -eq 0 ]; then
    local d_timers=backup
    if [ "$mode" != http ]; then
      d_timers="$d_timers,cert"
    fi
    ask_list timers "Timer aktivieren? (backup = nächtliche Sicherung, cert = tägliche Zertifikatsprüfung)" \
      "backup,cert" "$d_timers"
  fi

  if [ "$ufw" = ask ]; then
    local d_ufw=n
    if ufw_active; then
      d_ufw=y
    fi
    ask_yes ufw "ufw-Regeln für OpenSSH und 80/443 setzen (und ufw einschalten, falls aus)?" "$d_ufw"
  fi

  if [ "$timezone_given" -eq 0 ]; then
    local tz_now
    tz_now=$(current_timezone)
    ask timezone "Zeitzone setzen? (aktuell: $tz_now; leer = unverändert, z. B. Europe/Berlin)" ""
  fi
  if [ -n "$timezone" ] && [ ! -e "/usr/share/zoneinfo/$timezone" ]; then
    die "'$timezone' ist keine bekannte Zone — 'timedatectl list-timezones' zeigt die Auswahl"
  fi

  if [ -z "$acme" ]; then
    if [ -n "$email" ]; then
      ask_yes acme "acme_email=$email eintragen (das Panel bestellt dann selbst Zertifikate für eigene Sites)?" y
    else
      ask_yes acme "Let's Encrypt für eigene Sites vorbereiten? (trägt acme_email ein, braucht eine Adresse)" n
    fi
  fi
  if [ "$acme" = y ] && [ -z "$email" ]; then
    ask email "E-Mail für das ACME-Konto" ""
    if [ -n "$email" ]; then
      valid_email "$email" || die "'$email' sieht nicht wie eine E-Mail-Adresse aus"
    else
      acme=n
      warn "ohne Adresse bleibt acme_email ungesetzt (im Panel unter /settings nachtragbar)"
    fi
  fi
}

summary() {
  step "Zusammenfassung"
  note "Paket:        kodimans-panel (apt, $repo_url)"
  case $mode in
    http) note "Oberfläche:   http://<server>/ — Port 80, kein TLS" ;;
    letsencrypt) note "Oberfläche:   https://$domain/ — Let's Encrypt, Konto $email" ;;
    cert) note "Oberfläche:   https://${domain:-<server>}/ — vorhandenes Zertifikat" ;;
  esac
  note "Zusatzpakete: ${extras:-keine}"
  note "Timer:        ${timers:-keine}"
  if [ "$ufw" = y ]; then
    note "Firewall:     Regeln für OpenSSH und 80/443 (ufw wird bei Bedarf eingeschaltet)"
  else
    note "Firewall:     bleibt unverändert"
  fi
  note "Zeitzone:     ${timezone:-unverändert}"
  if [ "$acme" = y ]; then
    note "acme_email:   $email"
  else
    note "acme_email:   nicht gesetzt (unter /settings nachtragbar)"
  fi
  note "Konto:        wird hier NICHT angelegt — das macht der Browser unter /setup"

  if [ "$dry_run" -eq 1 ]; then
    printf '\n'
    note "Trockenlauf: es wird nichts geschrieben, nur gezeigt"
  fi
  if asks; then
    local go=y
    ask_yes go "Installation so starten?" y
    if [ "$go" != y ]; then
      say "Abgebrochen — nichts geändert."
      exit 1
    fi
  fi
}

step_base() {
  step "Grundpakete"
  apt_update
  note "nginx, git, openssh-client, openssl, curl, gnupg, ca-certificates"
  run env DEBIAN_FRONTEND=noninteractive apt-get install -y -q \
    ca-certificates curl gnupg nginx git openssh-client openssl
}

step_repo() {
  step "APT-Repository"
  if [ "$dry_run" -eq 1 ]; then
    note "Schlüssel laden: $key_url"
    note "Fingerprint gegen $key_fpr_expected prüfen — bei Abweichung Abbruch"
    note "install -m 0644 <schlüssel> $keyring"
    note "schreiben: $sources"
    note "  deb [signed-by=$keyring] $repo_url stable main"
    note "apt-get update"
    return 0
  fi

  local tmp fpr=""
  tmp=$(mktemp -d)
  # shellcheck disable=SC2064  # $tmp ist hier schon gesetzt; es soll genau dieser Pfad weg
  trap "rm -rf '$tmp'" EXIT

  # Immer laden und prüfen, auch wenn schon ein Schlüssel liegt: sonst würde
  # eine andere Repository-URL (Spiegel, Tippfehler, PANEL_REPO_URL) mit dem
  # alten, richtigen Schlüssel eingetragen, ohne dass jemand den neuen
  # Schlüssel je gesehen hat. Erst nach dem Vergleich wird geschrieben.
  note "lade $key_url"
  curl -fsSL "$key_url" -o "$tmp/archive.asc" \
    || die "Schlüssel nicht erreichbar ($key_url) — Netz oder URL prüfen
   (ohne Netz käme auch apt-get update nicht durch)"
  fpr=$(gpg --batch --show-keys --with-colons "$tmp/archive.asc" 2>/dev/null \
    | awk -F: '/^fpr:/ {print $10; exit}')
  if [ "$fpr" != "$key_fpr_expected" ]; then
    die "der Schlüssel unter $key_url hat den Fingerprint ${fpr:-unbekannt},
   erwartet $key_fpr_expected. Das ist nicht dieses Repository (oder ein
   ersetzter Schlüssel) — es wurde nichts eingetragen."
  fi

  if [ -s "$keyring" ] \
    && [ "$(gpg --batch --show-keys --with-colons "$keyring" 2>/dev/null \
      | awk -F: '/^fpr:/ {print $10; exit}')" = "$key_fpr_expected" ]; then
    note "Archivschlüssel liegt schon unter $keyring (Fingerprint stimmt)"
  else
    install -m 0644 "$tmp/archive.asc" "$keyring"
    note "Schlüssel nach $keyring (Fingerprint $fpr)"
  fi

  printf 'deb [signed-by=%s] %s stable main\n' "$keyring" "$repo_url" >"$tmp/sources.list"
  if [ -f "$sources" ] && cmp -s "$tmp/sources.list" "$sources"; then
    note "$sources ist schon eingetragen"
  else
    install -m 0644 "$tmp/sources.list" "$sources"
    note "eingetragen: $sources"
  fi
  rm -rf "$tmp"
  trap - EXIT

  apt_update
}

step_package() {
  step "kodimans-panel"
  # --force-confold: eine bereits angepasste /etc/kodimans/panel.toml bleibt
  # stehen. Ohne das würde dpkg bei einem zweiten Lauf interaktiv nachfragen
  # und in einem Skript auf die Vorgabe zurückfallen.
  run env DEBIAN_FRONTEND=noninteractive apt-get install -y -q \
    -o Dpkg::Options::=--force-confold kodimans-panel
  if [ "$dry_run" -eq 1 ]; then
    return 0
  fi
  if ! pkg_installed kodimans-panel; then
    die "apt hat kodimans-panel nicht installiert — Ausgabe oben prüfen
   (deb $repo_url stable main eingetragen? passende Architektur?)"
  fi
  note "installiert: kodimans-panel $(pkg_version kodimans-panel)"
  if ! grep -qs 'sites-enabled' /etc/nginx/nginx.conf; then
    die "/etc/nginx/nginx.conf bindet sites-enabled/*.conf nicht ein, paneld
   verweigert dann den Start. Im http-Block ergänzen:
     include /etc/nginx/sites-enabled/*.conf;
   danach dieses Skript erneut starten."
  fi
}

step_extras() {
  if [ -z "$extras" ]; then
    note "keine Zusatzpakete gewählt"
    return 0
  fi
  step "Zusatzpakete"
  local entry
  local -a tokens=()
  IFS=',' read -r -a tokens <<<"$extras"
  for entry in "${tokens[@]}"; do
    case $entry in
      php)
        note "PHP-FPM — im Site-Formular unter /sites die passende Version wählen"
        run env DEBIAN_FRONTEND=noninteractive apt-get install -y -q php-fpm
        ;;
      mariadb)
        note "MariaDB — Datenbanken je Site unter /databases (root@localhost per Socket)"
        run env DEBIAN_FRONTEND=noninteractive apt-get install -y -q \
          mariadb-server mariadb-client
        ;;
      docker)
        local -a docker_pkgs=()
        if [ "$dry_run" -eq 0 ] \
          && apt-cache policy docker-ce 2>/dev/null | grep -q 'Candidate: [0-9]'; then
          docker_pkgs=(docker-ce)
          note "Docker aus dem docker-Repository (docker-ce)"
        else
          docker_pkgs=(docker.io docker-compose-v2)
          note "Docker aus der Distribution (docker.io) plus compose-v2"
        fi
        run env DEBIAN_FRONTEND=noninteractive apt-get install -y -q "${docker_pkgs[@]}"
        run systemctl enable --now docker
        ;;
      fail2ban)
        note "fail2ban mit dem beiliegenden Filter für das Login"
        run env DEBIAN_FRONTEND=noninteractive apt-get install -y -q fail2ban
        if [ -f "$examples/fail2ban/kodimans-panel-login.conf" ]; then
          run install -m 0644 "$examples/fail2ban/kodimans-panel-login.conf" \
            /etc/fail2ban/filter.d/kodimans-panel-login.conf
          run install -m 0644 "$examples/fail2ban/kodimans-panel-login.local" \
            /etc/fail2ban/jail.d/kodimans-panel-login.local
        else
          warn "Beispiele fehlen unter $examples/fail2ban — fail2ban bleibt ohne Panel-Jail"
        fi
        run systemctl enable fail2ban
        run systemctl restart fail2ban
        ;;
    esac
  done
}

# Setzt einen Schlüssel in der Conffile: jede Zeile mit demselben Namen (auch
# auskommentiert) fliegt raus, die neue kommt ans Ende. Zwei Kopien desselben
# Schlüssels sind für panel-web ein Fehler, an dem es nicht mehr startet.
toml_set() { # toml_set SCHLÜSSEL ZEILE
  local key=$1 line=$2 tmp
  if [ "$dry_run" -eq 1 ]; then
    note "$key: $line"
    return 0
  fi
  [ -f "$toml" ] || die "$toml fehlt — ist das Paket installiert?"
  tmp=$(mktemp)
  grep -v -E "^[[:space:]]*#?[[:space:]]*${key}[[:space:]]*=" "$toml" >"$tmp" || true
  printf '%s\n' "$line" >>"$tmp"
  install -m 0640 -o root -g kodimans "$tmp" "$toml"
  rm -f "$tmp"
  note "$key gesetzt"
}

step_config() {
  step "Einstellungen ($toml)"
  if [ "$acme" = y ] && [ -n "$email" ]; then
    toml_set acme_email "acme_email = \"$email\""
  else
    note "acme_email bleibt wie in der Datei (nachtragbar unter /settings)"
  fi
  if in_list docker "$extras"; then
    if [ "$dry_run" -eq 0 ] && grep -qE '^[[:space:]]*docker_allowed_prefixes' "$toml"; then
      note "docker_allowed_prefixes ist schon gesetzt"
    else
      toml_set docker_allowed_prefixes 'docker_allowed_prefixes = ["web-"]'
      note "Docker: das Panel darf Container mit dem Präfix web- anfassen"
    fi
  fi
  run systemctl restart paneld panel-web
  note "paneld und panel-web lesen die Datei beim Start — neu gestartet"
}

step_vhost() { # step_vhost http|tls
  local kind=$1 src backup="" out keep=0 replace=n
  case $kind in
    http) src=$examples/kodimans-panel-ui.conf ;;
    tls) src=$examples/kodimans-panel-ui-tls.conf ;;
    *) die "intern: unbekannter Vhost-Typ '$kind'" ;;
  esac
  step "nginx-Vhost ($kind)"
  if [ ! -f "$src" ]; then
    if [ "$dry_run" -eq 0 ]; then
      die "Vorlage fehlt: $src (Paket installiert? In Basisimages mit path-exclude=/usr/share/doc/* fehlen die Beispiele bis 0.4.1)"
    fi
    # Im Trockenlauf auf einem Host ohne Paket ist das erwartbar: die Vorlage
    # kommt in Schritt 4, der hier nur angekündigt wird.
    note "Vorlage kommt mit dem Paket: $src"
  fi

  if [ -f "$vhost" ] && cmp -s "$src" "$vhost"; then
    note "der Vhost ist schon der aus dem Paket"
  elif [ -f "$vhost" ] \
    && { cmp -s "$examples/kodimans-panel-ui.conf" "$vhost" \
      || cmp -s "$examples/kodimans-panel-ui-tls.conf" "$vhost"; }; then
    # Unveränderte Vorlage, nur die falsche Art (HTTP statt TLS oder umgekehrt):
    # da steckt kein Betriebswissen drin, die wird umgestellt.
    note "der vorhandene Vhost ist die jeweils andere Vorlage aus dem Paket — wird auf $kind umgestellt"
  elif [ -f "$vhost" ]; then
    # Ein angepasster Vhost ist Betriebswissen (echte Client-IP hinter einem
    # vorgeschalteten Proxy, zusätzliche Ports, eigene Zertifikatspfade). Er
    # wird nicht stillschweigend ersetzt.
    note "der vorhandene Vhost weicht von der Vorlage ab (eigene Anpassungen?)"
    if [ "$replace_vhost" -eq 1 ]; then
      replace=y
    else
      ask_yes replace "Vhost durch die Vorlage ersetzen? (nein = Anpassungen behalten)" n
    fi
    if [ "$replace" = y ]; then
      backup="$vhost.bak.$(date +%Y%m%d-%H%M%S)"
      note "gesichert: $backup"
      run cp -a "$vhost" "$backup"
    else
      keep=1
      note "behalte $vhost — nur nginx -t und reload"
      if [ "$kind" = tls ] && ! vhost_is_tls; then
        warn "der vorhandene Vhost terminiert kein TLS — die Oberfläche bleibt damit auf HTTP"
      fi
    fi
  fi

  if [ "$keep" -eq 0 ]; then
    run install -m 0644 "$src" "$vhost"
    run ln -sfn ../sites-available/kodimans-panel-ui "$vhost_link"
    if [ -e /etc/nginx/sites-enabled/default ]; then
      note "entferne /etc/nginx/sites-enabled/default — die Willkommensseite belegt Port 80"
      run rm -f /etc/nginx/sites-enabled/default
    fi
  fi

  if [ "$dry_run" -eq 1 ]; then
    note "nginx -t, dann systemctl reload nginx"
    return 0
  fi
  if ! out=$(nginx -t 2>&1); then
    printf '%s\n' "$out" >&2
    if [ "$keep" -eq 0 ] && [ -n "$backup" ]; then
      warn "stelle die vorherige Fassung wieder her: $backup"
      cp -a "$backup" "$vhost"
    fi
    die "nginx -t ist gescheitert — der Vhost wurde nicht aktiviert"
  fi
  note "nginx -t: ok"
  systemctl enable nginx >/dev/null 2>&1 || true
  systemctl reload-or-restart nginx || die "nginx ließ sich nicht neu laden"
  note "nginx ist neu geladen"
}

write_renewal_hook() {
  local hook=/etc/letsencrypt/renewal-hooks/deploy/kodimans-panel-tls tmp
  if [ "$dry_run" -eq 1 ]; then
    note "Erneuerungs-Hook anlegen: $hook (RENEWED_LINEAGE = $domain)"
    return 0
  fi
  tmp=$(mktemp -d)
  cat >"$tmp/hook" <<'HOOK'
#!/bin/sh
# Von packaging/install.sh angelegt: übernimmt ein erneuertes Zertifikat in den
# Pfad, den der Panel-Vhost liest, und lädt nginx neu. certbot ruft dieses
# Verzeichnis bei jeder Erneuerung auf (/etc/letsencrypt/renewal-hooks/deploy/).
set -eu
lineage=${RENEWED_LINEAGE:-}
[ -n "$lineage" ] || exit 0
[ "${lineage##*/}" = "@DOMAIN@" ] || exit 0
install -m 0600 "$lineage/fullchain.pem" /etc/kodimans-panel/tls/fullchain.pem
install -m 0600 "$lineage/privkey.pem" /etc/kodimans-panel/tls/privkey.pem
systemctl reload nginx
HOOK
  sed -e "s|@DOMAIN@|$domain|g" "$tmp/hook" >"$tmp/hook.final"
  install -d -m 0755 /etc/letsencrypt/renewal-hooks/deploy
  install -m 0755 "$tmp/hook.final" "$hook"
  rm -rf "$tmp"
  note "Erneuerungs-Hook: $hook"
}

step_letsencrypt() {
  step "Let's Encrypt für $domain"
  run env DEBIAN_FRONTEND=noninteractive apt-get install -y -q certbot

  if [ "$dry_run" -eq 0 ]; then
    local resolved
    resolved=$(getent ahostsv4 "$domain" 2>/dev/null | awk 'NR==1 {print $1}')
    if [ -n "$resolved" ]; then
      note "$domain zeigt auf $resolved"
    else
      warn "$domain löst nicht auf — certbot scheitert, solange der Name nicht auf diesen Server zeigt"
    fi
  fi

  # --standalone: nginx hält Port 80, deshalb die Hooks. --keep-until-expiring
  # lässt ein gültiges Zertifikat stehen, ein zweiter Lauf bestellt also nicht
  # unnötig neu (Let's Encrypt begrenzt Duplikate pro Woche).
  note "nginx wird für die Bestellung kurz gestoppt — Port 80 muss von außen ankommen"
  run certbot certonly --standalone --non-interactive --agree-tos --no-eff-email \
    --keep-until-expiring --cert-name "$domain" --email "$email" \
    --pre-hook 'systemctl stop nginx' --post-hook 'systemctl start nginx' \
    -d "$domain"

  if [ "$dry_run" -eq 0 ] && [ ! -s "/etc/letsencrypt/live/$domain/fullchain.pem" ]; then
    die "certbot hat kein Zertifikat hinterlegt — Ausgabe oben prüfen.
   Häufigste Gründe: der A-Record zeigt nicht auf diesen Server, Port 80 ist von
   außen nicht erreichbar oder eine fremde Portfreigabe belegt 80.
   Ohne TLS weiter:  --mode http
   Eigenes Zertifikat: --mode cert --cert /pfad/fullchain.pem --key /pfad/privkey.pem"
  fi

  run install -d -m 0700 "$tls_dir"
  run install -m 0600 "/etc/letsencrypt/live/$domain/fullchain.pem" "$tls_dir/fullchain.pem"
  run install -m 0600 "/etc/letsencrypt/live/$domain/privkey.pem" "$tls_dir/privkey.pem"
  note "Zertifikat liegt unter $tls_dir und wird von certbots Timer erneuert"
  write_renewal_hook
}

cert_matches_key() {
  local cpub kpub
  cpub=$(openssl x509 -in "$tls_dir/fullchain.pem" -noout -pubkey 2>/dev/null || true)
  kpub=$(openssl pkey -in "$tls_dir/privkey.pem" -pubout 2>/dev/null || true)
  [ -n "$cpub" ] && [ "$cpub" = "$kpub" ]
}

# Zwei Pfade auf dieselbe Datei? Dann ist ein `install src dst` ein Fehler
# ("are the same file"), obwohl nichts zu tun ist.
same_file() { [ "$(readlink -f "$1")" = "$(readlink -f "$2" 2>/dev/null || true)" ]; }

step_cert_copy() {
  step "Vorhandenes Zertifikat"
  if [ -z "$cert_file" ]; then
    note "behalte $tls_dir/{fullchain,privkey}.pem"
  else
    run install -d -m 0700 "$tls_dir"
    if same_file "$cert_file" "$tls_dir/fullchain.pem"; then
      note "Zertifikat liegt schon unter $tls_dir/fullchain.pem"
    else
      run install -m 0600 "$cert_file" "$tls_dir/fullchain.pem"
      note "Zertifikat kopiert nach $tls_dir/fullchain.pem"
    fi
    if same_file "$key_file" "$tls_dir/privkey.pem"; then
      note "Schlüssel liegt schon unter $tls_dir/privkey.pem"
    else
      run install -m 0600 "$key_file" "$tls_dir/privkey.pem"
      note "Schlüssel kopiert nach $tls_dir/privkey.pem"
    fi
  fi
  if [ "$dry_run" -eq 1 ]; then
    return 0
  fi
  if [ ! -s "$tls_dir/fullchain.pem" ] || [ ! -s "$tls_dir/privkey.pem" ]; then
    die "$tls_dir ist unvollständig — fullchain.pem und privkey.pem gehören beide dorthin"
  fi
  if ! cert_matches_key; then
    die "Zertifikat und Schlüssel unter $tls_dir passen nicht zusammen — nginx würde
   mit 'cannot load certificate' abbrechen"
  fi
  note "Zertifikat und Schlüssel passen zusammen, gültig bis: $(openssl x509 -in "$tls_dir/fullchain.pem" -noout -enddate 2>/dev/null | sed -e 's/^notAfter=//' || true)"
}

add_ufw_rule() { # add_ufw_rule "App-Profil" "Port-Fallback"
  local app=$1 fallback=$2
  if [ "$dry_run" -eq 0 ] && ufw status 2>/dev/null | grep -qF "$app"; then
    note "Regel vorhanden: $app"
    return 0
  fi
  if [ "$dry_run" -eq 0 ] && ufw app info "$app" >/dev/null 2>&1; then
    run ufw allow "$app"
  else
    run ufw allow "$fallback"
  fi
}

step_firewall() {
  if [ "$ufw" != y ]; then
    note "Firewall bleibt unverändert"
    return 0
  fi
  step "Firewall (ufw)"
  if ! command -v ufw >/dev/null 2>&1; then
    run env DEBIAN_FRONTEND=noninteractive apt-get install -y -q ufw
  fi
  # OpenSSH zuerst: ufw --force enable ohne diese Regel wäre ein Aussperren.
  add_ufw_rule OpenSSH 22/tcp
  add_ufw_rule "Nginx Full" 80,443/tcp
  run ufw --force enable
  if [ "$dry_run" -eq 0 ]; then
    ufw status | sed -n '1,12p'
  fi
}

step_timers() {
  if [ -z "$timers" ]; then
    note "keine Timer aktiviert"
    return 0
  fi
  step "Timer"
  local entry unit
  local -a tokens=()
  IFS=',' read -r -a tokens <<<"$timers"
  for entry in "${tokens[@]}"; do
    case $entry in
      backup) unit=panel-backup.timer ;;
      cert) unit=panel-cert-check.timer ;;
      *) die "intern: unbekannter Timer '$entry'" ;;
    esac
    run systemctl enable --now "$unit"
    note "$unit aktiv"
  done
}

step_timezone() {
  if [ -z "$timezone" ]; then
    note "Zeitzone bleibt $(current_timezone)"
    return 0
  fi
  step "Zeitzone"
  run timedatectl set-timezone "$timezone"
  run systemctl restart paneld panel-web
  note "$timezone — Dienste neu gestartet, damit sie die Zone lesen"
}

verify() {
  step "Prüfen"
  if [ "$dry_run" -eq 1 ]; then
    note "/healthz auf 127.0.0.1:8443 und über nginx würden jetzt geprüft"
    return 0
  fi
  local failed=0 unit health probe url attempt
  for unit in nginx paneld panel-web; do
    if systemctl is-active --quiet "$unit"; then
      note "$unit läuft"
    else
      warn "$unit läuft nicht"
      failed=1
    fi
  done

  if health=$(curl -fsS --retry 5 --retry-connrefused --retry-delay 1 --max-time 5 http://127.0.0.1:8443/healthz 2>/dev/null); then
    note "panel-web antwortet: $health"
  else
    warn "panel-web antwortet nicht auf http://127.0.0.1:8443/healthz"
    failed=1
  fi

  # Alte nginx-Worker können unmittelbar nach reload noch die Standardseite
  # ausliefern. Auch ein vorübergehendes 404 erneut prüfen.
  url=http://127.0.0.1/healthz
  if [ "$mode" != http ]; then
    url=https://127.0.0.1/healthz
  fi
  for attempt in {1..10}; do
    probe=$(curl -sSk --max-time 2 -o /dev/null -w '%{http_code}' "$url" 2>/dev/null || true)
    if [ "$probe" = 200 ] || [ "$attempt" -eq 10 ]; then
      break
    fi
    sleep 1
  done
  if [ "$probe" = 200 ]; then
    note "nginx reicht /healthz durch (HTTP 200)"
  else
    warn "nginx liefert /healthz nicht (HTTP ${probe:-keine Antwort})"
    failed=1
  fi

  if command -v panelctl >/dev/null 2>&1; then
    say ""
    panelctl doctor 2>&1 | sed -n '1,16p' || true
  fi

  if [ "$failed" -eq 1 ]; then
    printf '\n' >&2
    warn "Journal: journalctl -u paneld -n 40 --no-pager · journalctl -u nginx -n 40 --no-pager"
    die "die Prüfung ist nicht sauber durchgelaufen (siehe oben) — nichts wurde zurückgerollt"
  fi
}

final_summary() {
  step "Fertig"
  local host ip
  ip=$(hostname -I 2>/dev/null | awk '{print $1}')
  host=${domain:-${ip:-$(hostname 2>/dev/null || say server)}}
  case $mode in
    http) say "   Oberfläche: http://$host/" ;;
    *) say "   Oberfläche: https://$host/" ;;
  esac
  say ""
  note "Erstes Konto: Browser öffnen, /setup ausfüllen (Admin-Konto). Passwörter setzt dieses Skript nicht."
  note "Diagnose:    sudo panelctl doctor · sudo panelctl ping · journalctl -u paneld -f"
  note "Updates:     /update im Panel oder 'sudo panelctl update start panel'"
  if [ "$mode" = letsencrypt ]; then
    note "Zertifikat:  systemctl list-timers | grep certbot · sudo certbot renew --dry-run"
  fi
  note "Doku:        docs/INSTALL-UBUNTU.md"
}

main() {
  parse_args "$@"
  preflight
  collect
  summary
  step_base
  step_repo
  step_package
  # Erst jetzt sind die Vorlagen vorhanden. Minimalimages schließen /usr/share/doc
  # häufig aus. Nur für alte Pakete bis 0.4.1 auf den früheren Pfad ausweichen.
  if [ ! -d "$examples" ] && [ -d /usr/share/doc/kodimans-panel/examples ]; then
    examples=/usr/share/doc/kodimans-panel/examples
  fi
  step_extras
  step_config
  if [ "$mode" = http ]; then
    step_vhost http
  else
    if [ "$mode" = letsencrypt ]; then
      step_letsencrypt
    else
      step_cert_copy
    fi
    step_vhost tls
  fi
  step_firewall
  step_timers
  step_timezone
  verify
  final_summary
}

# Nur die Fragen lesen FD 3. Bash behält die Skript-Pipe, und Unterprozesse
# können weder Skriptzeilen noch weitere Terminaleingaben von stdin lesen.
main "$@" 3<&0 </dev/null
