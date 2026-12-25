#!/usr/bin/env python3
"""Build the small libraries that encore-patch carries inside itself (addHelpers in patcher/main.mm).

  build_helpers.py    build/tweak/helpers/*.dylib, and a header with each for patcher/main.mm

EncoreApps16 only builds with inputs that are not published (README.md). These need nothing but Xcode, so what they supply can be
changed, and works with any release of EncoreApps16. Most of their sources are those of the compatibility libraries. Once EncoreApps16
has a function itself, encore_fill_gaps leaves it there, except for those that addHelpers calls `better`.
"""
import subprocess
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
SHIMS = ROOT / 'shims'
OUT = ROOT / 'build/tweak/helpers'
TARGET = ['-target', 'arm64-apple-ios16.0']
SWIFT = ['swiftc', *TARGET, '-O', '-parse-as-library']


def run(*args):
    subprocess.run(['xcrun', '--sdk', 'iphoneos', *map(str, args)], cwd=OUT, check=True)


def finish(name, header):
    """Without local names, signed, and as the array `header` in <header>.h."""
    library = OUT / (name + '.dylib')
    run('strip', '-x', library)
    subprocess.run(['ldid', '-S', '-Cadhoc', str(library)], check=True)
    (OUT / (header + '.h')).write_text('static const unsigned char %s[] = {%s};\n' % (header, ','.join(map(str, library.read_bytes()))))


def c_library(name, source, header):
    run('clang', *TARGET, '-mcpu=apple-a9', '-O2', '-Wall', '-Werror', '-dynamiclib', '-install_name', '@rpath/%s.dylib' % name,
        HERE / source, '-o', name + '.dylib')
    finish(name, header)


def section():
    run(*SWIFT, '-emit-library', '-module-name', 'EncoreSection', HERE / 'Section.swift',
        '-Xlinker', '-install_name', '-Xlinker', '@rpath/EncoreSection.dylib', '-o', 'EncoreSection.dylib')
    finish('EncoreSection', 'kSectionLibrary')


def gaps():
    with ThreadPoolExecutor() as pool:
        for job in [
            # In a module of the framework's name, for its symbols to have Apple's names.
            pool.submit(run, *SWIFT, '-module-name', 'ImagePlayground', '-enable-library-evolution',
                        '-emit-object', SHIMS / 'image-playground/Controller.swift', '-o', 'playground.o'),
            pool.submit(run, *SWIFT, '-wmo', '-module-name', 'EncoreGaps', '-emit-object', SHIMS / 'intents/IndexingKeys.swift',
                        SHIMS / 'newer/Functions.swift', HERE / 'AsyncErrors.swift', '-o', 'functions.o'),
            pool.submit(run, 'clang++', '-std=c++17', *TARGET, '-O2', '-D_LIBCPP_DISABLE_AVAILABILITY',
                        '-c', SHIMS / 'newer/MemoryResource.cpp', '-o', 'memory-resource.o'),
            pool.submit(run, 'clang', *TARGET, '-O2', '-Wall', '-Werror', '-c', SHIMS / 'missing/swiftui/Popover.c', '-o', 'popover.o'),
            pool.submit(run, 'clang', *TARGET, '-c', SHIMS / 'missing/swiftui/Popover.s', '-o', 'popover-types.o'),
        ]:
            job.result()
    run('swiftc', *TARGET, '-emit-library', 'playground.o', 'functions.o', 'memory-resource.o', 'popover.o', 'popover-types.o',
        '-lc++', '-framework', 'SwiftUI', '-Xlinker', '-install_name', '-Xlinker', '@rpath/EncoreGaps.dylib', '-o', 'EncoreGaps.dylib')
    finish('EncoreGaps', 'kGapsLibrary')


def build():
    """The folder of the headers."""
    OUT.mkdir(parents=True, exist_ok=True)
    with ThreadPoolExecutor() as pool:
        for job in (pool.submit(c_library, 'EncoreFloatArrays', 'FloatArrays.c', 'kFloatLibrary'),
                    pool.submit(c_library, 'EncoreDiagnose', 'Diagnose.c', 'kDiagnoseLibrary'),
                    pool.submit(section), pool.submit(gaps)):
            job.result()
    return OUT


if __name__ == '__main__':
    print(build())
