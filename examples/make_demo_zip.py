"""Create a deterministic, synthetic ZIP for the report demo; never overwrite."""
import argparse
from pathlib import Path
import zipfile


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('destination', type=Path)
    args = parser.parse_args()
    rows = [('docs/release-notes.txt', b'Version 1.0; sample release notes.\n'),
            ('assets/sample.txt', b'Sample image descriptor.\n'),
            ('docs/synthetic-example.txt', b'A' * 32768),
            ('docs/repetitive-test.txt', b'B' * 24576),
            ('README.txt', b'Synthetic fixture, not a real release.\n')]
    with args.destination.open('xb') as destination:
        with zipfile.ZipFile(destination, 'w', compression=zipfile.ZIP_DEFLATED) as archive:
            for name, data in rows:
                member = zipfile.ZipInfo(name, date_time=(2024, 1, 1, 0, 0, 0))
                member.compress_type = zipfile.ZIP_DEFLATED
                archive.writestr(member, data)
    print(f'Created synthetic ZIP: {args.destination}')


if __name__ == '__main__':
    main()
