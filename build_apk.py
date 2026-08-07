import os, sys, zipfile, subprocess, glob, shutil

def build():
    root_dir = os.path.dirname(os.path.abspath(__file__))
    output_apk = os.path.join(root_dir, "app-unsigned.apk")
    signed_apk = os.path.join(root_dir, "com.sznaner.bgmz9-patched.apk")
    
    if os.path.exists(output_apk):
        os.remove(output_apk)
    if os.path.exists(signed_apk):
        os.remove(signed_apk)
        
    print(f"Creating ZIP archive: {output_apk}")
    
    # Files in root to include
    root_files = [
        "AndroidManifest.xml",
        "resources.arsc",
        "bundle.properties"
    ]
    root_files += [os.path.basename(p) for p in glob.glob(os.path.join(root_dir, "classes*.dex"))]
    
    with zipfile.ZipFile(output_apk, 'w', zipfile.ZIP_DEFLATED) as z:
        for fname in root_files:
            fpath = os.path.join(root_dir, fname)
            if os.path.exists(fpath):
                print(f"Adding {fname}...")
                z.write(fpath, fname)
                
        # Add contents of apk/ folder
        apk_sub_dir = os.path.join(root_dir, "apk")
        if os.path.exists(apk_sub_dir):
            for r, dirs, files in os.walk(apk_sub_dir):
                for file in files:
                    full_path = os.path.join(r, file)
                    rel_path = os.path.relpath(full_path, apk_sub_dir)
                    # Skip existing META-INF signature files
                    if rel_path.upper().startswith("META-INF") and any(rel_path.upper().endswith(ext) for ext in [".SF", ".RSA", ".DSA", ".MF"]):
                        continue
                    z.write(full_path, rel_path)

    print(f"Unsigned APK created successfully. Size: {os.path.getsize(output_apk)} bytes")
    
    # Sign with jarsigner
    keystore = os.path.join(root_dir, "debug.keystore")
    if not os.path.exists(keystore):
        print("Generating debug.keystore...")
        cmd_gen = [
            "keytool", "-genkey", "-v",
            "-keystore", keystore,
            "-storepass", "android",
            "-alias", "androiddebugkey",
            "-keypass", "android",
            "-keyalg", "RSA",
            "-keysize", "2048",
            "-validity", "10000",
            "-dname", "CN=Android Debug,O=Android,C=US"
        ]
        subprocess.run(cmd_gen, check=True)
        
    jarsigner_bin = shutil.which("jarsigner")
    if not jarsigner_bin:
        win_jarsigner = r"C:\Program Files\Java\jdk1.8.0_212\bin\jarsigner.exe"
        if os.path.exists(win_jarsigner):
            jarsigner_bin = win_jarsigner
        else:
            jarsigner_bin = "jarsigner"
            
    print(f"Using jarsigner: {jarsigner_bin}")
    shutil.copyfile(output_apk, signed_apk)
    
    print(f"Signing APK: {signed_apk}...")
    jarsigner_cmd = [
        jarsigner_bin,
        "-keystore", keystore,
        "-storepass", "android",
        "-keypass", "android",
        "-digestalg", "SHA-256",
        "-sigalg", "SHA256withRSA",
        signed_apk,
        "androiddebugkey"
    ]
    subprocess.run(jarsigner_cmd, check=True)


    print(f"APK successfully signed! Output: {signed_apk} (Size: {os.path.getsize(signed_apk)} bytes)")

if __name__ == "__main__":
    build()
