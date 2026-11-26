# cryptor.mjs

أداة سطر أوامر (CLI) لتشفير وفك تشفير الملفات والمجلدات عبر Streams باستخدام AES-256-GCM وscrypt وAAD (DVCR01).

## الاستخدام

node .\cryptor.mjs encrypt .\secret.txt .\secret.txt.enc "MyPassword123"
node .\cryptor.mjs decrypt .\secret.txt.enc .\secret.restored.txt "MyPassword123"
node .\cryptor.mjs encrypt-dir .\src-dir .\enc-dir "MyPassword123" --ignore-dirs "node_modules,.git" --ignore-exts ".log" --progress
node .\cryptor.mjs decrypt-dir .\enc-dir .\restored-dir "MyPassword123" --progress
