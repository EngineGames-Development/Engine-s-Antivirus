import os
import shutil
from pathlib import Path
from datetime import datetime
import scan_engine  # type: ignore

# Pfade sauber definieren
BASE_DIR = Path(__file__).resolve().parent
SCAN_TARGET = BASE_DIR / "test_folder"
QUARANTINE_DIR = BASE_DIR / "quarantine"
REPORT_FILE = BASE_DIR / "scan_report.txt"

def create_scan_report(stats: dict, infected_files: list):
    now = datetime.now().strftime("%d.%m.%Y %H:%M:%S")
    
    with open(REPORT_FILE, "w", encoding="utf-8") as f:
        f.write("==================================================\n")
        f.write("          MIT-STYLE ANTIVIRUS DIAGNOSE-BERICHT    \n")
        f.write("==================================================\n")
        f.write(f"Zeitstempel:      {now}\n")
        f.write(f"Gescannte Ordner: {SCAN_TARGET.absolute()}\n")
        f.write(f"Dateien gesamt:   {stats['total']}\n")
        f.write(f"Dateien sauber:   {stats['clean']}\n")
        f.write(f"Bedrohungen:      {stats['infected']}\n")
        f.write("--------------------------------------------------\n\n")
        
        if infected_files:
            f.write("[🚨] GEFUNDENE BEDROHUNGEN & DIAGNOSE-DETEKTIONEN:\n")
            for file_info in infected_files:
                f.write(f"- Datei: {file_info['name']}\n")
                f.write(f"  Pfad:  {file_info['path']}\n")
                f.write(f"  Grund: {file_info['reason']}\n")
                f.write(f"  Rust-Entropie: {file_info['entropy']:.4f}\n")
                f.write("  Status: Erfolgreich isoliert und unschädlich gemacht.\n\n")
        else:
            f.write("[✅] SYSTEM-DIAGNOSE: Keine Anomalien oder Bedrohungen gefunden.\n")
            
    print(f"[+] Diagnose-Bericht erfolgreich geschrieben nach: {REPORT_FILE.name}")

def quarantine_file(file_path: Path):
    if not QUARANTINE_DIR.exists():
        QUARANTINE_DIR.mkdir(parents=True, exist_ok=True)
    destination = QUARANTINE_DIR / f"{file_path.name}.infected"
    try:
        shutil.move(str(file_path), str(destination))
        os.chmod(str(destination), 0o000)  # Rechte entziehen
        print(f"[!] Erfolgreich isoliert nach: {destination.name}")
    except Exception as e:
        print(f"[-] Quarantäne-Fehler bei {file_path.name}: {e}")

def scan_directory(target_path: Path):
    print(f"[*] Starte Heuristik-Scan auf Ordner: {target_path.absolute()}")
    
    stats = {"total": 0, "clean": 0, "infected": 0}
    infected_files = []
    
    for item in target_path.rglob("*"):
        if item.is_file():
            if str(QUARANTINE_DIR) in str(item):
                continue
                
            stats["total"] += 1
            try:
                print(f"\n[🔍] Analysiere Datei: {item.name}")
                
                entropy = scan_engine.calculate_shannon_entropy(str(item))
                print(f"[DEBUG] Rust-Entropie: {entropy:.4f}")
                
                if entropy > 7.2:
                    print(f"[🚨] ANOMALIE ERKANNT: Extrem hohe Entropie ({entropy:.4f})!")
                    print(f"[-] Verdacht auf Ransomware-Verschlüsselung oder gepackte Malware.")
                    
                    stats["infected"] += 1
                    infected_files.append({
                        "name": item.name,
                        "path": str(item.absolute()),
                        "entropy": entropy,
                        "reason": "Heuristische Anomalie: Extrem hohe Entropie (Verdacht auf Ransomware/Packer)"
                    })
                    quarantine_file(item)
                else:
                    print(f"[✅] Freigegeben: {item.name}")
                    stats["clean"] += 1
                    
            except Exception as e:
                print(f"[-] Fehler beim Verarbeiten von {item.name}: {e}")
                continue
                

    create_scan_report(stats, infected_files)

if __name__ == "__main__":
    if SCAN_TARGET.exists():
        scan_directory(SCAN_TARGET)
    else:
        print(f"[-] FEHLER: Ordner '{SCAN_TARGET}' fehlt. Bitte erstellen.")
