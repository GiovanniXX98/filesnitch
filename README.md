# 🛡️ FileSnitch — Monitor Processi, Mappa Cartelle & Gatekeeper Root (Linux)

**FileSnitch** è un'applicazione Desktop nativa per Linux (**GTK4 + Libadwaita + Cairo + sensore kernel C `fanotify`**), ispirata all'architettura demone + UI + regole di **OpenSnitch**, pensata per osservare e controllare in tempo reale **come processi, script e agenti AI si spostano tra le cartelle del filesystem**.

> 📖 **Spiegazione interattiva inclusa:** apri [`spiegazione_filesnitch.html`](./spiegazione_filesnitch.html) nel browser per esplorare passo-passo l'intera architettura (sensori `fanotify`/`/proc`, motore regole e UI GTK4).

---

## ✨ Funzionalità principali

1. **🗺️ Mappa Live degli Spostamenti tra Cartelle (Cairo Canvas)**
   - Mostra a sinistra il confine del **Workspace Attivo** e a destra le **Cartelle Esterne** monitorate (es. `/etc`, `/root`, `/tmp`, home utente, `/usr/local`).
   - Disegna le transizioni direzionali (`Cartella A ➔ Cartella B`) di processi, script e agenti AI sui file letti, modificati o eseguiti.

2. **🧬 Ispezione Profonda `/proc` (`proc_inspector.py`)**
   - Ricostruisce la catena esatta dei processi (*lineage*, es. `#1 systemd(1) → #2 sshd(...) → #3 bash(...) → #4 python3[script.py](...)`).
   - Estrae automaticamente lo script eseguito dagli interpreti (`python3`, `bash`, `sh`, `node`, `perl`, `ruby`, `php`, ecc. o comandi inline `-c`).
   - Legge `UID / eUID / utente`, **Linux Capabilities** (`CAP_SYS_ADMIN`, `CAP_SETUID`, ecc.) ed eventuali connessioni attive verso **IP esterni** (da `/proc/net/tcp*`, `udp*` e `SSH_CONNECTION`), classificandole tra `loopback`, `lan` e `internet`.

3. **🚨 Doppia Modalità: Osservazione Utente vs Gatekeeper Kernel (`fanotify`)**
   - **Avvio senza password (`user_live`):** parte subito tracciando `/proc` e `inotify` in user-space tramite [`user_watcher.py`](./filesnitch_app/user_watcher.py).
   - **Gatekeeper Kernel (`fanotify_kernel` via `pkexec` / `sudo`):** il sensore C [`engine/filesnitch_sensor.c`](./engine/filesnitch_sensor.c) usa `FAN_CLASS_CONTENT` (`FAN_OPEN_EXEC_PERM` e `FAN_OPEN_PERM`) per **congelare il processo nel kernel Linux** (timeout di sicurezza configurable, default 15s) finché non decidi **Consenti / Blocca** dal pannello inline GTK4 ([`prompt_dialog.py`](./filesnitch_app/ui/prompt_dialog.py), sicuro su Wayland) per tre trigger chiave:
     1. **Uscita dal Workspace (`WORKSPACE_ESCAPE`)**
     2. **Esecuzione script da IP esterno (`EXTERNAL_IP`)**
     3. **Acquisizione o uso di privilegi Root (`ROOT_PRIVILEGE`)**, escludendo i classici demoni di sistema elencati in [`config.py`](./filesnitch_app/config.py).
   - **Regole Persistenti ("Sempre"):** salvate in JSON sotto `~/.config/filesnitch/rules/*.json` e gestibili dalla scheda **Regole & Cartelle**.

---

## 🛠️ Prerequisiti (Linux / Ubuntu / Debian)

- Compilatore `gcc` (con header Linux per `<sys/fanotify.h>`)
- `python3` (3.10+)
- Bindings GTK4 & Libadwaita: `python3-gi`, `gir1.2-gtk-4.0`, `gir1.2-adw-1`, `python3-cairo`
- `polkit` / `pkexec` (o `sudo`) per la modalità Gatekeeper Root

Esempio installazione dipendenze su Ubuntu/Debian:
```bash
sudo apt install gcc python3 python3-gi python3-cairo gir1.2-gtk-4.0 gir1.2-adw-1
```

---

## 🚀 Avvio Rapido

```bash
git clone https://github.com/<tuo-utente>/filesnitch.git
cd filesnitch
make
./filesnitch
```

- All'avvio FileSnitch parte subito in **Modalità Osservazione Live** senza chiedere password.
- Per attivare il blocco kernel `fanotify`, clicca **`🛡️ Attiva Gatekeeper Root (fanotify)`** nella barra superiore (richiede autenticazione `Polkit / pkexec`).
- Puoi testare subito uno spostamento fuori workspace premendo **`🧪 Test Spostamento`** nella barra del Workspace.
- Per avviare direttamente il demone root da terminale:
  ```bash
  make run-root
  ```

### Test automatici & Launcher desktop
```bash
make test             # compila il sensore C ed esegue gli 8 unit test unittest
make install-desktop  # installa ~/.local/share/applications/filesnitch.desktop
```

---

## 📂 Struttura del progetto

- [`filesnitch`](./filesnitch) — Launcher desktop GTK4 (auto-compila `bin/filesnitch-sensor` se mancante).
- [`filesnitch-root-daemon`](./filesnitch-root-daemon) — Avviatore privilegiato per il demone + sensore `fanotify`.
- [`engine/filesnitch_sensor.c`](./engine/filesnitch_sensor.c) — Sensore kernel C ad alte prestazioni su `fanotify` con cache deduplicata e timeout anti-deadlock.
- [`filesnitch_app/daemon.py`](./filesnitch_app/daemon.py) — Demone centrale su socket UNIX (`/dev/shm/filesnitch.sock`).
- [`filesnitch_app/user_watcher.py`](./filesnitch_app/user_watcher.py) — Osservatore rootless (`/proc` polling + `inotify`).
- [`filesnitch_app/proc_inspector.py`](./filesnitch_app/proc_inspector.py) — Albero `/proc`, estrazione script, Linux Capabilities e socket IP esterne.
- [`filesnitch_app/rules.py`](./filesnitch_app/rules.py) — Motore regole persistenti e di sessione.
- [`filesnitch_app/config.py`](./filesnitch_app/config.py) — Percorsi monitorati di default, filtri rumore e whitelist demoni di sistema.
- [`filesnitch_app/ui/`](./filesnitch_app/ui) — Interfaccia GTK4/Libadwaita (`main_window.py`, `graph_canvas.py`, `prompt_dialog.py`).
- [`tests/test_filesnitch.py`](./tests/test_filesnitch.py) — Suite unit test (`unittest`).
- [`spiegazione_filesnitch.html`](./spiegazione_filesnitch.html) — Spiegazione visiva interattiva dell'architettura.
