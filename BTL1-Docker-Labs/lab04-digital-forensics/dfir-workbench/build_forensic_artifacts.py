import os
import subprocess
from PIL import Image, ImageDraw

EV = "/evidence"
os.makedirs(EV, exist_ok=True)


def run(cmd):
    print(f"[cmd] {cmd}", flush=True)
    subprocess.run(cmd, shell=True, check=True)


def main():
    # Ensure Linux-only artifacts (steghide + guaranteed real openssl SHA-512 shadow hash) exist inside Lab8!
    l8 = os.path.join(EV, "Lab8_Linux_Triage_and_Stego")
    stego_dir = os.path.join(l8, "stego")
    etc_dir = os.path.join(l8, "etc")
    os.makedirs(stego_dir, exist_ok=True)
    os.makedirs(etc_dir, exist_ok=True)

    dog_steg = os.path.join(stego_dir, "dog_steghide.jpg")
    if not os.path.exists(dog_steg):
        img = Image.new("RGB", (640, 360), color=(95, 45, 75))
        draw = ImageDraw.Draw(img)
        draw.rectangle([20, 20, 620, 340], outline=(255, 255, 255), width=4)
        draw.text((40, 160), "STEGHIDE PROTECTED IMAGE (passphrase: blueteam)", fill=(255, 255, 255))
        img.save(dog_steg, "JPEG", quality=92)
        payload = os.path.join(stego_dir, "_tmp_steg.txt")
        with open(payload, "w") as f:
            f.write("BTL1_STEGHIDE_FLAG{extracted_with_passphrase_blueteam}\n")
        run(f'steghide embed -cf "{dog_steg}" -ef "{payload}" -p "blueteam" -f')
        os.remove(payload)
        print(f"[+] Created real steghide image: {dog_steg}", flush=True)

    # Guarantee real glibc SHA-512 crypt hash for password "summer" so John cracks it in <1s!
    shadow_path = os.path.join(etc_dir, "shadow")
    shash = subprocess.check_output("openssl passwd -6 summer", shell=True, text=True).strip()
    with open(shadow_path, "w") as f:
        f.write(
            "root:*:19800:0:99999:7:::\n"
            f"jdoe:{shash}:20010:0:99999:7:::\n"
            f"svc_backup:{shash}:20040:0:99999:7:::\n"
        )
    print("[+] Refreshed /evidence/Lab8_Linux_Triage_and_Stego/etc/shadow with live openssl SHA-512 hash ('summer')", flush=True)
    print("[+] Lab 04 DFIR Workbench ready! Inspect all folders in /evidence/Lab1..Lab10", flush=True)


if __name__ == "__main__":
    main()
