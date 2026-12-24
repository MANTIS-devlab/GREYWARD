"""Reject transformed or incomplete qualification payloads before graphical testing."""
import json
from pathlib import Path
import runpy
import sys

package = Path(__file__).resolve().parents[2]/'packaging/greyward-dms'
build = runpy.run_path(str(package/'evolution/build.py'))
verify = runpy.run_path(str(package/'verify.py'))
root = Path(sys.argv[1])
receipt = json.loads((root/'release.json').read_text())
if (receipt['releaseId'] != build['ID'] or receipt['activation']['eligible'] is not False
        or not receipt['activation']['pending'] or receipt['authenticationReceiptSha256'] != build['PREDECESSOR_RECEIPT_SHA256']
        or receipt['inputs'] != dict(source=build['SOURCE'], vendor=build['VENDOR'])
        or receipt['policySha256'] != build['digest'](package/'evolution/cli-policy.json')
        or set(build['QT']) != verify['QT_RUNTIME']
        or any(receipt['compatibility'].get(k) != v for k,v in build['QT'].items())):
    raise ValueError('Mismatched or activatable qualification package')
for folder, key in [('plugins','firstPartyFiles'), ('shell','shellFiles')]:
    entries = build['inventory'](root/folder)
    if not entries or entries != receipt[key]:
        raise ValueError('Incomplete or rewritten ' + folder)
if build['inventory'](root/'bin') != {'dms':receipt['binarySha256'],
                                      'libdux-qt-runtime.so.0':receipt['runtimeSha256']}:
    raise ValueError('Runtime changed after compilation')
if build['digest'](root/'cli-policy.json') != receipt['policySha256']:
    raise ValueError('Unexpected CLI policy')
print('Qualification payload matches its build receipt')
