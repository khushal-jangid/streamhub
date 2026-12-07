# -*- mode: python ; coding: utf-8 -*-
from PyInstaller.utils.hooks import collect_all

datas = [('C:/Users/choya/OneDrive/Desktop/all movies app/all movies app/StreamHub/StreamHub/build/vlc_runtime.zip', '.'), ('C:/Users/choya/OneDrive/Desktop/all movies app/all movies app/StreamHub/StreamHub/build/streamhub.ico', '.')]
binaries = []
hiddenimports = ['clr', 'webview', 'webview.platforms.winforms', 'webview.platforms.edgechromium', 'bottle', 'proxy_tools', 'PIL.Image', 'PIL.ImageDraw', 'qrcode']
tmp_ret = collect_all('webview')
datas += tmp_ret[0]; binaries += tmp_ret[1]; hiddenimports += tmp_ret[2]
tmp_ret = collect_all('pythonnet')
datas += tmp_ret[0]; binaries += tmp_ret[1]; hiddenimports += tmp_ret[2]
tmp_ret = collect_all('clr_loader')
datas += tmp_ret[0]; binaries += tmp_ret[1]; hiddenimports += tmp_ret[2]


a = Analysis(
    ['C:/Users/choya/OneDrive/Desktop/all movies app/all movies app/StreamHub/StreamHub/app.py'],
    pathex=[],
    binaries=binaries,
    datas=datas,
    hiddenimports=hiddenimports,
    hookspath=[],
    hooksconfig={},
    runtime_hooks=[],
    excludes=[],
    noarchive=False,
    optimize=0,
)
pyz = PYZ(a.pure)

exe = EXE(
    pyz,
    a.scripts,
    a.binaries,
    a.datas,
    [],
    name='StreamHub',
    debug=False,
    bootloader_ignore_signals=False,
    strip=False,
    upx=True,
    upx_exclude=[],
    runtime_tmpdir=None,
    console=False,
    disable_windowed_traceback=False,
    argv_emulation=False,
    target_arch=None,
    codesign_identity=None,
    entitlements_file=None,
    icon=['C:/Users/choya/OneDrive/Desktop/all movies app/all movies app/StreamHub/StreamHub/build/streamhub.ico'],
)
