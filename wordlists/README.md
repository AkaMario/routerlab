# Diccionarios descargados (`wordlists/`)

Copias locales (18-dic-2026) de listas públicas de credenciales por defecto para
routers/CPE. Se usan desde `routerbrute.py` con `--csv`, `--users-file` o
`--passwords-file`.

## Ficheros y aliases de `--csv`

| Fichero local | Alias `--csv` | Contenido | Origen |
|---|---|---|---|
| `many-passwords.csv` | `many-passwords` | ~2.860 filas (544 usuarios y ~820 contraseñas únicas) con fabricante, modelo, tipo de acceso | https://github.com/many-passwords/many-passwords |
| `defaultcreds-cheat-sheet.csv` | `defaultcreds` | ~3.770 filas (1.125 usuarios y ~1.690 contraseñas únicas) | https://github.com/ihebski/DefaultCreds-cheat-sheet |
| `drumworks-router-default-passwords.csv` | `drumworks` | 637 modelos de router con IP de login, usuario/clave por defecto, tipo de credencial y fuente oficial (incluye filas de Claro, Movistar y Tigo Colombia) | https://github.com/Drumworks/router-default-passwords (CC BY 4.0) |
| `seclists/default-credentials/default-passwords.txt` / `.csv` | `seclists` (el CSV) | Lista global de credenciales por defecto (~2.876 filas) | https://github.com/danielmiessler/SecLists |
| `seclists/routers/*` | — | 465 ficheros `fabricante_default-users.txt` y `fabricante_default-passwords.txt` (Huawei, ZTE, Technicolor, Arris, Hitron, Sagemcom, etc.) | https://github.com/danielmiessler/SecLists/tree/master/Passwords/Default-Credentials/Routers |

## Uso rápido

```bash
# CSV por alias (se resuelve dentro de wordlists/)
python3 routerbrute.py -u http://192.168.1.1 --mac 00:11:22:C1:08:4D --csv many-passwords

# CSV por ruta
python3 routerbrute.py -u http://192.168.1.1 --csv wordlists/defaultcreds-cheat-sheet.csv

# Ficheros de un fabricante concreto de SecLists
python3 routerbrute.py -u http://192.168.1.1 \
    --users-file       wordlists/seclists/routers/huawei_default-users.txt \
    --passwords-file   wordlists/seclists/routers/huawei_default-passwords.txt
```

`--csv` es repetible y acepta CSV con cabeceras: usuario (`username`, `user`,
`login`, `default_username`) y contraseña (`password`, `pass`, `pwd`,
`default_password`). Los marcadores `<blank>`/`(none)` se ignoran.

Nota: importar un CSV añade todos sus usuarios y contraseñas, así que el número
de combinaciones crece (p. ej. `many-passwords` → ~514.000 combinaciones).
Empieza con `--gen` para ver el total y usa `--stop-on-lockout`, `--delay` y
`--max-attempts` según el caso.

Solo para equipos propios o con autorización escrita.
