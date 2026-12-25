# ReleaseProof portable source · v1.0.0

Requires Python 3.10 or newer installed separately. No third-party
runtime dependency, administrator access, service, network or IDE is needed.
Extract the ZIP into a trusted local directory. Open a terminal in the extracted
`releaseproof-v1.0.0/` folder.

## Windows (PowerShell 7 or cmd.exe)

```powershell
py -3 --version
py -3 -m releaseproof manifest verify --root examples examples/manifest.json
py -3 -m releaseproof manifest verify --root examples examples/manifest.json --format html > report.html
py -3 -m unittest discover -s tests -v
```

Open `report.html` in a browser. Use PowerShell 7 or cmd.exe for redirection;
PowerShell 5.1 can write UTF-16. If the Python launcher is unavailable, use
`python` after checking its version.

## Linux

```sh
python3 --version
python3 -m releaseproof manifest verify --root examples examples/manifest.json
python3 -m releaseproof manifest verify --root examples examples/manifest.json --format html > report.html
python3 -m unittest discover -s tests -v
xdg-open report.html  # or open it in your browser manually
```

The included synthetic demonstration returns 0 (pass). The report's exit
status has the same meaning as text/JSON output; consult the README. This
archive contains source, not a precompiled executable.

### Optional wheel

If the matching wheel is included as a separate release asset, install locally
from the directory where you downloaded it:

```sh
python -m pip install --no-index --no-deps releaseproof-1.0.0-py3-none-any.whl
releaseproof --version
```

Use a new virtual environment if you prefer isolation. This install changes only
that Python environment; running from source needs no installation.

## По-русски

Распакуй архив, установи Python 3.10+ отдельно и выполни команды выше в
папке с исходниками. CLI и HTML-отчёт работают локально, без сторонних библиотек.
`examples` содержит только синтетические данные. Подробности и ограничения —
в [README.ru.md](README.ru.md).
