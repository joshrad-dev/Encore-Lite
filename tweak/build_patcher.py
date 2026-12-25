#!/usr/bin/env python3
"""Build encore-patch alone. build.py makes the packages, with inputs that are not published; this needs only Xcode and ldid.

Output: build/tweak/patcher/encore-patch-{rootful,rootless,roothide}, and encore-patch-mac for `encore-patch rewrite` on a Mac.
On a phone with the package it can be run from any folder: it takes the libraries and lists from the package.
"""
import subprocess
import sys
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE / 'helpers'))
import build_helpers  # noqa: E402

PATCHER = HERE / 'patcher'
OUT = HERE.parent / 'build/tweak/patcher'
FLAGS = ['-std=c++17', '-fobjc-arc', '-O2', '-Wall', '-Werror', '-Wno-missing-field-initializers', '-framework', 'Foundation', '-I', build_helpers.OUT,
         *(PATCHER / n for n in ('metallib.cpp', 'fixups.cpp', 'rewrite.cpp', 'exports.cpp', 'main.mm'))]


def run(*args):
    subprocess.run([str(a) for a in args], check=True)


def device(number, name):
    out = OUT / ('encore-patch-' + name)
    run('xcrun', '--sdk', 'iphoneos', 'clang++', '-target', 'arm64-apple-ios16.0', '-mcpu=apple-a9', '-DENCORE_JAILBREAK=%d' % number, *FLAGS, '-o', out)
    run('strip', '-x', out)
    run('ldid', '-S%s' % (PATCHER / 'entitlements.plist'), out)


def main():
    build_helpers.build()
    OUT.mkdir(parents=True, exist_ok=True)
    with ThreadPoolExecutor() as pool:
        for job in (*(pool.submit(device, number, name) for number, name in enumerate(('rootful', 'rootless', 'roothide'))),
                    pool.submit(run, 'clang++', *FLAGS, '-o', OUT / 'encore-patch-mac')):
            job.result()
    print(OUT)


if __name__ == '__main__':
    main()
