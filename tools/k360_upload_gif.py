#!/usr/bin/env python3
"""Zero-dependency standalone K360 LCD uploader (up to 10 MB on Phase 5 firmware).

Uses native Windows SetupAPI + HID (MI_01) + WinUSB Bulk (MI_00 EP 0x04/0x83)
matching MSIDTOLEDDll.dll's exact wire protocol without the 1 MB MSI Center cap.
"""

import argparse
import ctypes
import ctypes.wintypes as wt
import os
import struct
import subprocess
import sys
import time
import uuid

VID = 0x0DB0
PID = 0xB130
MAX_CUSTOM_BYTES_P5 = 0x009FFFFC  # 10,485,756 bytes (0x08400000..0x08DFFFFF - 4B size hdr)
LEGACY_MAX_BYTES = 0x000FFFFC     # 1,048,572 bytes
DEFAULT_WINUSB_GUID = "{1D4B2365-4749-48EA-B38A-031916151225}"

GENERIC_READ = 0x80000000
GENERIC_WRITE = 0x40000000
FILE_SHARE_READ = 0x00000001
FILE_SHARE_WRITE = 0x00000002
OPEN_EXISTING = 3
FILE_FLAG_OVERLAPPED = 0x40000000
INVALID_HANDLE = ctypes.c_void_p(-1).value
ERROR_IO_PENDING = 997
ERROR_SEM_TIMEOUT = 121
WAIT_OBJECT_0 = 0
DIGCF_PRESENT = 0x02
DIGCF_DEVICEINTERFACE = 0x10
PIPE_TRANSFER_TIMEOUT = 0x03

setupapi = ctypes.windll.setupapi
hid = ctypes.windll.hid
kernel32 = ctypes.windll.kernel32
winusb = ctypes.windll.winusb


class GUID(ctypes.Structure):
    _fields_ = [
        ("Data1", wt.DWORD),
        ("Data2", wt.WORD),
        ("Data3", wt.WORD),
        ("Data4", ctypes.c_ubyte * 8),
    ]


class SP_DEVICE_INTERFACE_DATA(ctypes.Structure):
    _fields_ = [
        ("cbSize", wt.DWORD),
        ("InterfaceClassGuid", GUID),
        ("Flags", wt.DWORD),
        ("Reserved", ctypes.c_size_t),
    ]


class HIDD_ATTRIBUTES(ctypes.Structure):
    _fields_ = [
        ("Size", wt.DWORD),
        ("VendorID", wt.USHORT),
        ("ProductID", wt.USHORT),
        ("VersionNumber", wt.USHORT),
    ]


class HIDP_CAPS(ctypes.Structure):
    _fields_ = [
        ("Usage", wt.USHORT),
        ("UsagePage", wt.USHORT),
        ("InputReportByteLength", wt.USHORT),
        ("OutputReportByteLength", wt.USHORT),
        ("FeatureReportByteLength", wt.USHORT),
        ("Reserved", wt.USHORT * 17),
        ("NumberLinkCollectionNodes", wt.USHORT),
        ("NumberInputButtonCaps", wt.USHORT),
        ("NumberInputValueCaps", wt.USHORT),
        ("NumberInputDataIndices", wt.USHORT),
        ("NumberOutputButtonCaps", wt.USHORT),
        ("NumberOutputValueCaps", wt.USHORT),
        ("NumberOutputDataIndices", wt.USHORT),
        ("NumberFeatureButtonCaps", wt.USHORT),
        ("NumberFeatureValueCaps", wt.USHORT),
        ("NumberFeatureDataIndices", wt.USHORT),
    ]


class USB_INTERFACE_DESCRIPTOR(ctypes.Structure):
    _fields_ = [
        ("bLength", ctypes.c_ubyte),
        ("bDescriptorType", ctypes.c_ubyte),
        ("bInterfaceNumber", ctypes.c_ubyte),
        ("bAlternateSetting", ctypes.c_ubyte),
        ("bNumEndpoints", ctypes.c_ubyte),
        ("bInterfaceClass", ctypes.c_ubyte),
        ("bInterfaceSubClass", ctypes.c_ubyte),
        ("bInterfaceProtocol", ctypes.c_ubyte),
        ("iInterface", ctypes.c_ubyte),
    ]


class WINUSB_PIPE_INFORMATION(ctypes.Structure):
    _fields_ = [
        ("PipeType", ctypes.c_int),
        ("PipeId", ctypes.c_ubyte),
        ("MaximumPacketSize", wt.USHORT),
        ("Interval", ctypes.c_ubyte),
    ]


class OVERLAPPED(ctypes.Structure):
    _fields_ = [
        ("Internal", ctypes.c_void_p),
        ("InternalHigh", ctypes.c_void_p),
        ("Offset", wt.DWORD),
        ("OffsetHigh", wt.DWORD),
        ("hEvent", ctypes.c_void_p),
    ]


def _setup_win32_prototypes():
    setupapi.SetupDiGetClassDevsW.argtypes = [ctypes.POINTER(GUID), wt.LPCWSTR, wt.HWND, wt.DWORD]
    setupapi.SetupDiGetClassDevsW.restype = ctypes.c_void_p
    setupapi.SetupDiEnumDeviceInterfaces.argtypes = [
        ctypes.c_void_p,
        ctypes.c_void_p,
        ctypes.POINTER(GUID),
        wt.DWORD,
        ctypes.POINTER(SP_DEVICE_INTERFACE_DATA),
    ]
    setupapi.SetupDiGetDeviceInterfaceDetailW.argtypes = [
        ctypes.c_void_p,
        ctypes.POINTER(SP_DEVICE_INTERFACE_DATA),
        ctypes.c_void_p,
        wt.DWORD,
        ctypes.POINTER(wt.DWORD),
        ctypes.c_void_p,
    ]
    setupapi.SetupDiDestroyDeviceInfoList.argtypes = [ctypes.c_void_p]

    kernel32.CreateFileW.argtypes = [wt.LPCWSTR, wt.DWORD, wt.DWORD, ctypes.c_void_p, wt.DWORD, wt.DWORD, ctypes.c_void_p]
    kernel32.CreateFileW.restype = ctypes.c_void_p
    kernel32.CloseHandle.argtypes = [ctypes.c_void_p]
    kernel32.CreateEventW.argtypes = [ctypes.c_void_p, wt.BOOL, wt.BOOL, wt.LPCWSTR]
    kernel32.CreateEventW.restype = ctypes.c_void_p
    kernel32.ResetEvent.argtypes = [ctypes.c_void_p]
    kernel32.WaitForSingleObject.argtypes = [ctypes.c_void_p, wt.DWORD]
    kernel32.WaitForSingleObject.restype = wt.DWORD
    kernel32.WriteFile.argtypes = [ctypes.c_void_p, ctypes.c_void_p, wt.DWORD, ctypes.POINTER(wt.DWORD), ctypes.POINTER(OVERLAPPED)]
    kernel32.ReadFile.argtypes = [ctypes.c_void_p, ctypes.c_void_p, wt.DWORD, ctypes.POINTER(wt.DWORD), ctypes.POINTER(OVERLAPPED)]
    kernel32.GetOverlappedResult.argtypes = [ctypes.c_void_p, ctypes.POINTER(OVERLAPPED), ctypes.POINTER(wt.DWORD), wt.BOOL]
    kernel32.CancelIoEx.argtypes = [ctypes.c_void_p, ctypes.POINTER(OVERLAPPED)]

    hid.HidD_GetHidGuid.argtypes = [ctypes.POINTER(GUID)]
    hid.HidD_GetAttributes.argtypes = [ctypes.c_void_p, ctypes.POINTER(HIDD_ATTRIBUTES)]
    hid.HidD_GetPreparsedData.argtypes = [ctypes.c_void_p, ctypes.POINTER(ctypes.c_void_p)]
    hid.HidP_GetCaps.argtypes = [ctypes.c_void_p, ctypes.POINTER(HIDP_CAPS)]
    hid.HidD_FreePreparsedData.argtypes = [ctypes.c_void_p]

    winusb.WinUsb_Initialize.argtypes = [ctypes.c_void_p, ctypes.POINTER(ctypes.c_void_p)]
    winusb.WinUsb_Free.argtypes = [ctypes.c_void_p]
    winusb.WinUsb_QueryInterfaceSettings.argtypes = [ctypes.c_void_p, ctypes.c_ubyte, ctypes.POINTER(USB_INTERFACE_DESCRIPTOR)]
    winusb.WinUsb_QueryPipe.argtypes = [ctypes.c_void_p, ctypes.c_ubyte, ctypes.c_ubyte, ctypes.POINTER(WINUSB_PIPE_INFORMATION)]
    winusb.WinUsb_SetPipePolicy.argtypes = [ctypes.c_void_p, ctypes.c_ubyte, wt.ULONG, wt.ULONG, ctypes.c_void_p]
    winusb.WinUsb_WritePipe.argtypes = [ctypes.c_void_p, ctypes.c_ubyte, ctypes.c_void_p, wt.ULONG, ctypes.POINTER(wt.ULONG), ctypes.c_void_p]
    winusb.WinUsb_ReadPipe.argtypes = [ctypes.c_void_p, ctypes.c_ubyte, ctypes.c_void_p, wt.ULONG, ctypes.POINTER(wt.ULONG), ctypes.c_void_p]


_setup_win32_prototypes()


def _guid_from_str(s):
    u = uuid.UUID(s)
    g = GUID()
    ctypes.memmove(ctypes.byref(g), u.bytes_le, 16)
    return g


def _enum_interface_paths(class_guid):
    hdev = setupapi.SetupDiGetClassDevsW(ctypes.byref(class_guid), None, None, DIGCF_PRESENT | DIGCF_DEVICEINTERFACE)
    if not hdev or hdev == INVALID_HANDLE:
        return []
    paths = []
    try:
        did = SP_DEVICE_INTERFACE_DATA()
        did.cbSize = ctypes.sizeof(did)
        cb_detail = 8 if ctypes.sizeof(ctypes.c_void_p) == 8 else 6
        idx = 0
        while setupapi.SetupDiEnumDeviceInterfaces(hdev, None, ctypes.byref(class_guid), idx, ctypes.byref(did)):
            req = wt.DWORD(0)
            setupapi.SetupDiGetDeviceInterfaceDetailW(hdev, ctypes.byref(did), None, 0, ctypes.byref(req), None)
            if req.value >= 6:
                buf = ctypes.create_string_buffer(req.value)
                ctypes.cast(buf, ctypes.POINTER(wt.DWORD))[0] = cb_detail
                if setupapi.SetupDiGetDeviceInterfaceDetailW(hdev, ctypes.byref(did), buf, req.value, None, None):
                    paths.append(ctypes.wstring_at(ctypes.addressof(buf) + 4))
            idx += 1
    finally:
        setupapi.SetupDiDestroyDeviceInfoList(hdev)
    return paths


def _query_mi00_winusb_guids():
    import winreg
    guids = []
    base = rf"SYSTEM\CurrentControlSet\Enum\USB\VID_{VID:04X}&PID_{PID:04X}&MI_00"
    try:
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, base) as k:
            for i in range(winreg.QueryInfoKey(k)[0]):
                inst = winreg.EnumKey(k, i)
                try:
                    with winreg.OpenKey(k, inst + r"\Device Parameters") as dp:
                        for name in ("DeviceInterfaceGUIDs", "DeviceInterfaceGUID"):
                            try:
                                val, _ = winreg.QueryValueEx(dp, name)
                                if isinstance(val, list):
                                    guids.extend(val)
                                elif isinstance(val, str):
                                    guids.append(val)
                            except FileNotFoundError:
                                pass
                except OSError:
                    pass
    except OSError:
        pass
    if DEFAULT_WINUSB_GUID not in guids:
        guids.append(DEFAULT_WINUSB_GUID)
    return guids


def find_hid_mi01():
    g = GUID()
    hid.HidD_GetHidGuid(ctypes.byref(g))
    for path in _enum_interface_paths(g):
        if f"vid_{VID:04x}" in path.lower() and f"pid_{PID:04x}" in path.lower():
            h = kernel32.CreateFileW(
                path,
                GENERIC_READ | GENERIC_WRITE,
                FILE_SHARE_READ | FILE_SHARE_WRITE,
                None,
                OPEN_EXISTING,
                FILE_FLAG_OVERLAPPED,
                None,
            )
            if h != INVALID_HANDLE:
                try:
                    attr = HIDD_ATTRIBUTES()
                    attr.Size = ctypes.sizeof(attr)
                    hid.HidD_GetAttributes(h, ctypes.byref(attr))
                    ppd = ctypes.c_void_p()
                    caps = HIDP_CAPS()
                    if hid.HidD_GetPreparsedData(h, ctypes.byref(ppd)):
                        hid.HidP_GetCaps(ppd, ctypes.byref(caps))
                        hid.HidD_FreePreparsedData(ppd)
                    if attr.VendorID == VID and attr.ProductID == PID:
                        return {
                            "path": path,
                            "vid": attr.VendorID,
                            "pid": attr.ProductID,
                            "usage_page": caps.UsagePage,
                            "usage": caps.Usage,
                            "in_len": caps.InputReportByteLength,
                            "out_len": caps.OutputReportByteLength,
                        }
                finally:
                    kernel32.CloseHandle(h)
    return None


def find_winusb_mi00():
    for gs in _query_mi00_winusb_guids():
        for path in _enum_interface_paths(_guid_from_str(gs)):
            if f"vid_{VID:04x}" in path.lower() and f"pid_{PID:04x}" in path.lower():
                h = kernel32.CreateFileW(
                    path,
                    GENERIC_READ | GENERIC_WRITE,
                    FILE_SHARE_READ | FILE_SHARE_WRITE,
                    None,
                    OPEN_EXISTING,
                    FILE_FLAG_OVERLAPPED,
                    None,
                )
                if h != INVALID_HANDLE:
                    wh = ctypes.c_void_p()
                    try:
                        if winusb.WinUsb_Initialize(h, ctypes.byref(wh)):
                            try:
                                idesc = USB_INTERFACE_DESCRIPTOR()
                                winusb.WinUsb_QueryInterfaceSettings(wh, 0, ctypes.byref(idesc))
                                pipes = []
                                for pi in range(idesc.bNumEndpoints):
                                    pinfo = WINUSB_PIPE_INFORMATION()
                                    winusb.WinUsb_QueryPipe(wh, 0, pi, ctypes.byref(pinfo))
                                    pipes.append((pinfo.PipeId, pinfo.PipeType, pinfo.MaximumPacketSize))
                                return {
                                    "guid": gs,
                                    "path": path,
                                    "interface": idesc.bInterfaceNumber,
                                    "pipes": pipes,
                                }
                            finally:
                                winusb.WinUsb_Free(wh)
                    finally:
                        kernel32.CloseHandle(h)
    return None


def _hid_write_64(h, pkt64, timeout_ms=1000):
    assert len(pkt64) == 64
    buf = ctypes.create_string_buffer(pkt64, 64)
    written = wt.DWORD(0)
    ov = OVERLAPPED()
    ov.hEvent = kernel32.CreateEventW(None, True, False, None)
    try:
        ok = kernel32.WriteFile(h, buf, 64, ctypes.byref(written), ctypes.byref(ov))
        if not ok:
            err = ctypes.GetLastError()
            if err != ERROR_IO_PENDING:
                raise OSError(err, f"HID WriteFile failed err={err}")
            w = kernel32.WaitForSingleObject(ov.hEvent, timeout_ms)
            if w != WAIT_OBJECT_0:
                kernel32.CancelIoEx(h, ctypes.byref(ov))
                raise TimeoutError(f"HID WriteFile timed out ({timeout_ms}ms)")
            if not kernel32.GetOverlappedResult(h, ctypes.byref(ov), ctypes.byref(written), False):
                err2 = ctypes.GetLastError()
                raise OSError(err2, f"HID WriteFile GetOverlappedResult err={err2}")
        return written.value
    finally:
        kernel32.CloseHandle(ov.hEvent)


def _hid_read_64(h, timeout_ms=1000):
    buf = ctypes.create_string_buffer(64)
    nread = wt.DWORD(0)
    ov = OVERLAPPED()
    ov.hEvent = kernel32.CreateEventW(None, True, False, None)
    try:
        ok = kernel32.ReadFile(h, buf, 64, ctypes.byref(nread), ctypes.byref(ov))
        if not ok:
            err = ctypes.GetLastError()
            if err != ERROR_IO_PENDING:
                raise OSError(err, f"HID ReadFile failed err={err}")
            w = kernel32.WaitForSingleObject(ov.hEvent, timeout_ms)
            if w != WAIT_OBJECT_0:
                kernel32.CancelIoEx(h, ctypes.byref(ov))
                return None
            if not kernel32.GetOverlappedResult(h, ctypes.byref(ov), ctypes.byref(nread), False):
                err2 = ctypes.GetLastError()
                raise OSError(err2, f"HID ReadFile GetOverlappedResult err={err2}")
        return bytes(buf.raw[: nread.value])
    finally:
        kernel32.CloseHandle(ov.hEvent)


def _get_service_status(name):
    res = subprocess.run(
        ["powershell", "-NoProfile", "-Command", f"(Get-Service -Name '{name}' -ErrorAction SilentlyContinue).Status"],
        capture_output=True, text=True
    )
    return res.stdout.strip()


def _is_admin():
    try:
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except Exception:
        return False


def audit_media_bytes(data):
    sz = len(data)
    if sz < 14:
        raise ValueError(f"File too small ({sz} bytes)")
    magic = data[:6]
    info = {
        "size": sz,
        "sum16": sum(data) & 0xFFFF,
        "kind": "unknown",
        "has_transparency": False,
        "delays_ms": [],
    }
    if data[:4] == b"K360":
        script_dir = os.path.dirname(os.path.abspath(__file__))
        if script_dir not in sys.path:
            sys.path.insert(0, script_dir)
        import k360s_codec
        return k360s_codec.audit_k360s_bytes(data)
    if magic in (b"GIF89a", b"GIF87a"):
        w, h, packed, _, _ = struct.unpack_from("<HHBBB", data, 6)
        gct = (3 << ((packed & 7) + 1)) if (packed & 0x80) else 0
        pos = 13 + gct
        n_frames = 0
        pending_delay_ms = 100
        pending_trans = False
        has_trans = False
        delays_ms = []
        while pos < sz:
            b = data[pos]
            pos += 1
            if b == 0x3B:
                break
            elif b == 0x21:
                if pos >= sz:
                    break
                label = data[pos]
                pos += 1
                if label == 0xF9 and pos + 5 <= sz and data[pos] == 4:
                    gce_packed = data[pos + 1]
                    delay_cs = data[pos + 2] | (data[pos + 3] << 8)
                    pending_delay_ms = (delay_cs if delay_cs > 0 else 10) * 10
                    pending_trans = (gce_packed & 1) != 0
                while pos < sz:
                    s = data[pos]
                    pos += 1
                    if s == 0:
                        break
                    pos += s
            elif b == 0x2C:
                if pos + 9 > sz:
                    break
                fp = data[pos + 8]
                pos += 9
                if fp & 0x80:
                    pos += 3 << ((fp & 7) + 1)
                if pos >= sz:
                    break
                pos += 1
                while pos < sz:
                    s = data[pos]
                    pos += 1
                    if s == 0:
                        break
                    pos += s
                n_frames += 1
                delays_ms.append(pending_delay_ms)
                if pending_trans:
                    has_trans = True
                pending_delay_ms = 100
                pending_trans = False
            else:
                break
        avg_delay = (sum(delays_ms) / len(delays_ms)) if delays_ms else 100.0
        est_fps = round(1000.0 / avg_delay, 2) if avg_delay > 0 else 0.0
        info.update(
            {
                "kind": magic.decode("ascii"),
                "width": w,
                "height": h,
                "frames": n_frames,
                "has_transparency": has_trans,
                "delays_ms": delays_ms,
                "avg_delay_ms": round(avg_delay, 1),
                "est_fps": est_fps,
            }
        )
    elif data[:2] == b"BM":
        w, h = 0, 0
        if sz >= 26:
            hdr_sz = struct.unpack_from("<I", data, 14)[0]
            if hdr_sz >= 12 and sz >= 26:
                w, h_raw = struct.unpack_from("<ii", data, 18)
                h = abs(h_raw)
        info.update({"kind": "BMP", "width": w, "height": h, "frames": 1})
    else:
        raise ValueError(f"Unsupported file header: {magic!r} (expected GIF89a/GIF87a, BM, or K360)")
    return info


def _audit_media_file(path):
    with open(path, "rb") as f:
        data = f.read()
    return data, audit_media_bytes(data)


def probe_device_status():
    return {
        "hid": find_hid_mi01(),
        "winusb": find_winusb_mi00(),
        "service_status": _get_service_status("MSI_Center_Service"),
        "is_admin": _is_admin(),
        "max_bytes_p5": MAX_CUSTOM_BYTES_P5,
        "legacy_max_bytes": LEGACY_MAX_BYTES,
    }


def cmd_probe():
    st = probe_device_status()
    hid_info = st["hid"]
    usb_info = st["winusb"]
    svc_status = st["service_status"]
    print("=== K360 Hardware & Service Probe (Read-Only) ===")
    if hid_info:
        print(
            f"[OK] HID MI_01 : VID=0x{hid_info['vid']:04X} PID=0x{hid_info['pid']:04X} "
            f"UP=0x{hid_info['usage_page']:04X} In={hid_info['in_len']}B Out={hid_info['out_len']}B"
        )
        print(f"     Path      : {hid_info['path']}")
    else:
        print("[ERR] HID MI_01 not found or could not open RW!")

    if usb_info:
        pipes_str = ", ".join(f"EP 0x{pid:02X} (type={pt}, maxPkt={mp})" for pid, pt, mp in usb_info["pipes"])
        print(f"[OK] WinUSB MI_00: Interface={usb_info['interface']} GUID={usb_info['guid']}")
        print(f"     Pipes       : {pipes_str}")
        print(f"     Path        : {usb_info['path']}")
    else:
        print("[ERR] WinUSB MI_00 not found or WinUsb_Initialize failed!")

    print(f"[INFO] MSI_Center_Service: {svc_status or 'NotFound'} | Admin={st['is_admin']}")
    print(f"[INFO] Phase 5 Custom Slot Cap: {MAX_CUSTOM_BYTES_P5:,} B ({MAX_CUSTOM_BYTES_P5 / (1024*1024):.2f} MiB)")
    return 0 if (hid_info and usb_info) else 2


def _stop_msi_service_cleanly(log_fn=None):
    cf = getattr(subprocess, "CREATE_NO_WINDOW", 0)
    res = subprocess.run(
        ["sc.exe", "stop", "MSI_Center_Service"],
        capture_output=True,
        text=True,
        check=False,
        creationflags=cf,
    )
    t0 = time.time()
    while time.time() - t0 < 8.0:
        st = _get_service_status("MSI_Center_Service")
        if st != "Running":
            break
        time.sleep(0.3)

    for img in ("MSI.CentralServer.exe", "MSI_Central_Service.exe"):
        subprocess.run(["taskkill", "/F", "/IM", img], capture_output=True, check=False, creationflags=cf)

    st = _get_service_status("MSI_Center_Service")
    if st == "Running":
        subprocess.run(
            ["taskkill", "/F", "/FI", "SERVICES eq MSI_Center_Service"],
            capture_output=True,
            check=False,
            creationflags=cf,
        )
        t1 = time.time()
        while time.time() - t1 < 4.0:
            st = _get_service_status("MSI_Center_Service")
            if st != "Running":
                break
            time.sleep(0.3)

    if st == "Running":
        detail = (res.stderr or res.stdout or "").strip()
        raise RuntimeError(f"Failed to stop MSI_Center_Service (status={st}): {detail}")
    if log_fn is not None:
        log_fn(f"MSI_Center_Service stopped (status={st or 'Stopped'}).")


def upload_bytes_to_k360(
    data,
    info=None,
    *,
    stop_service=False,
    no_switch=False,
    erase_ms_per_block=350,
    pace_ms=0.0,
    progress_cb=None,
    log_cb=None,
    cancel_event=None,
):
    if info is None:
        info = audit_media_bytes(data)
    sz = info["size"]
    if sz > MAX_CUSTOM_BYTES_P5:
        raise ValueError(f"File {sz:,} B exceeds 10 MB Phase 5 Flash partition cap ({MAX_CUSTOM_BYTES_P5:,} B)!")

    def _log(msg):
        if log_cb is not None:
            log_cb(msg)
        else:
            print(msg)

    def _prog(stage, pct, done_bytes=0, kbps=0.0, detail=""):
        if progress_cb is not None:
            progress_cb(stage, pct, done_bytes, sz, kbps, detail)

    def _check_cancel():
        if cancel_event is not None and cancel_event.is_set():
            raise RuntimeError("Upload cancelled by user")

    _check_cancel()
    _prog("probe", 1.0, 0, 0.0, "Probing HID MI_01 & WinUSB MI_00")

    hid_info = find_hid_mi01()
    usb_info = find_winusb_mi00()
    if not hid_info or not usb_info:
        raise RuntimeError("K360 MI_01 HID or MI_00 WinUSB interface unavailable.")
    pipe_ids = {pid for pid, _, _ in usb_info["pipes"]}
    if 0x04 not in pipe_ids or 0x83 not in pipe_ids:
        raise RuntimeError(f"Missing expected Bulk endpoints 0x04/0x83 on MI_00: {usb_info['pipes']}")

    svc_status = _get_service_status("MSI_Center_Service")
    stopped_svc = False
    if svc_status == "Running":
        if stop_service:
            if not _is_admin():
                raise PermissionError("Stopping MSI_Center_Service requires Administrator privileges.")
            _prog("service_stop", 2.0, 0, 0.0, "Stopping MSI_Center_Service")
            _log("Stopping MSI_Center_Service cleanly before upload...")
            _stop_msi_service_cleanly(_log)
            stopped_svc = True
            time.sleep(1.0)
        else:
            _log(
                "WARNING: MSI_Center_Service is Running and polls HID concurrently! "
                "If checksum verification fails, rerun as Admin with Stop Service enabled."
            )

    try:
        _check_cancel()
        # 1. HID MI_01 -> CMD 0xC0 (Initiate upload & block erase)
        h_hid = kernel32.CreateFileW(
            hid_info["path"],
            GENERIC_READ | GENERIC_WRITE,
            FILE_SHARE_READ | FILE_SHARE_WRITE,
            None,
            OPEN_EXISTING,
            FILE_FLAG_OVERLAPPED,
            None,
        )
        if h_hid == INVALID_HANDLE:
            raise OSError(ctypes.GetLastError(), "Failed to open HID MI_01")

        try:
            pkt_c0 = bytearray(64)
            pkt_c0[0] = 0xD0
            pkt_c0[1] = 0xC0
            struct.pack_into("<I", pkt_c0, 2, sz)
            pkt_c0[6] = 0x00
            _hid_write_64(h_hid, bytes(pkt_c0), timeout_ms=2000)

            num_blocks = (sz + 4 + 0xFFFF) >> 16
            erase_wait_s = max(0.2, (num_blocks * erase_ms_per_block) / 1000.0)
            _log(f"CMD 0xC0 sent -> waiting {erase_wait_s:.1f}s for {num_blocks} x 64 KB Flash block erase...")
            t_e0 = time.time()
            while True:
                _check_cancel()
                el = time.time() - t_e0
                frac = min(1.0, el / erase_wait_s)
                _prog("erase", 3.0 + frac * 12.0, 0, 0.0, f"Erasing {num_blocks} x 64 KB Flash blocks")
                if el >= erase_wait_s:
                    break
                time.sleep(min(0.1, erase_wait_s - el))
        finally:
            kernel32.CloseHandle(h_hid)

        # 2. WinUSB MI_00 -> Stream 60-byte chunks via EP 0x04 OUT / EP 0x83 IN ACK
        h_usb = kernel32.CreateFileW(
            usb_info["path"],
            GENERIC_READ | GENERIC_WRITE,
            FILE_SHARE_READ | FILE_SHARE_WRITE,
            None,
            OPEN_EXISTING,
            FILE_FLAG_OVERLAPPED,
            None,
        )
        if h_usb == INVALID_HANDLE:
            raise OSError(ctypes.GetLastError(), "Failed to open WinUSB MI_00")

        wh = ctypes.c_void_p()
        if not winusb.WinUsb_Initialize(h_usb, ctypes.byref(wh)):
            err = ctypes.GetLastError()
            kernel32.CloseHandle(h_usb)
            raise OSError(err, f"WinUsb_Initialize failed err={err}")

        try:
            tmo = wt.ULONG(5000)
            winusb.WinUsb_SetPipePolicy(wh, 0x04, PIPE_TRANSFER_TIMEOUT, ctypes.sizeof(tmo), ctypes.byref(tmo))
            winusb.WinUsb_SetPipePolicy(wh, 0x83, PIPE_TRANSFER_TIMEOUT, ctypes.sizeof(tmo), ctypes.byref(tmo))

            total_chunks = (sz + 59) // 60
            t_up0 = time.time()
            ack_buf = ctypes.create_string_buffer(64)
            out_buf = ctypes.create_string_buffer(64)
            transferred = wt.ULONG(0)

            for ci in range(total_chunks):
                _check_cancel()
                off = ci * 60
                chunk = data[off : off + 60]
                pkt = bytearray(64)
                pkt[0] = 0xD0
                pkt[1] = 0xC1
                pkt[2 : 2 + len(chunk)] = chunk
                ctypes.memmove(out_buf, bytes(pkt), 64)

                if not winusb.WinUsb_WritePipe(wh, 0x04, out_buf, 64, ctypes.byref(transferred), None):
                    raise OSError(ctypes.GetLastError(), f"WinUsb_WritePipe EP 0x04 failed at chunk {ci}/{total_chunks}")

                ack_ok = False
                for _ in range(6):
                    if winusb.WinUsb_ReadPipe(wh, 0x83, ack_buf, 64, ctypes.byref(transferred), None):
                        ack_ok = True
                        break
                    time.sleep(0.005)
                if not ack_ok:
                    raise TimeoutError(f"WinUsb_ReadPipe EP 0x83 ACK timeout at chunk {ci}/{total_chunks}")

                if pace_ms > 0:
                    time.sleep(pace_ms / 1000.0)

                if (ci & 0x3F) == 0x3F or ci + 1 == total_chunks:
                    dt = max(0.001, time.time() - t_up0)
                    done_b = min(sz, off + len(chunk))
                    kbps = done_b / 1024.0 / dt
                    _prog("stream", 15.0 + (done_b / sz) * 77.0, done_b, kbps, f"{done_b:,}/{sz:,} B ({kbps:.1f} KB/s)")
                    if log_cb is None:
                        pct = done_b / sz * 100.0
                        print(f"\rStreaming EP 0x04/0x83: {done_b:,}/{sz:,} B ({pct:5.1f}%, {kbps:6.1f} KB/s)", end="", flush=True)
            if log_cb is None:
                print()
            else:
                dt = max(0.001, time.time() - t_up0)
                _log(f"Streamed {sz:,} B in {dt:.1f}s ({sz / 1024.0 / dt:.1f} KB/s).")
        finally:
            winusb.WinUsb_Free(wh)
            kernel32.CloseHandle(h_usb)

        # 3. Wait 1.0s then HID MI_01 -> CMD 0xC2 Checksum Verify & CMD 0x70 Switch Display
        _prog("verify", 94.0, sz, 0.0, "Verifying device Flash sum16 checksum (CMD 0xC2)")
        time.sleep(1.0)
        h_hid2 = kernel32.CreateFileW(
            hid_info["path"],
            GENERIC_READ | GENERIC_WRITE,
            FILE_SHARE_READ | FILE_SHARE_WRITE,
            None,
            OPEN_EXISTING,
            FILE_FLAG_OVERLAPPED,
            None,
        )
        if h_hid2 == INVALID_HANDLE:
            raise OSError(ctypes.GetLastError(), "Failed to reopen HID MI_01 for CMD 0xC2")

        try:
            pkt_c2 = bytearray(64)
            pkt_c2[0] = 0xD0
            pkt_c2[1] = 0xC2
            dev_sum16 = None
            for _attempt in range(6):
                _hid_write_64(h_hid2, bytes(pkt_c2), timeout_ms=1000)
                for _ in range(6):
                    rsp = _hid_read_64(h_hid2, timeout_ms=500)
                    if rsp and len(rsp) >= 4 and rsp[0] == 0xD0 and rsp[1] == 0xC2:
                        dev_sum16 = rsp[2] | (rsp[3] << 8)
                        break
                if dev_sum16 is not None:
                    break
                time.sleep(0.1)

            if dev_sum16 is None:
                raise TimeoutError("Timed out waiting for HID CMD 0xC2 checksum response")

            _log(f"Checksum verify: device=0x{dev_sum16:04X}, expected=0x{info['sum16']:04X}")
            if dev_sum16 != info["sum16"]:
                raise RuntimeError(
                    f"Upload checksum mismatch (device=0x{dev_sum16:04X} != expected=0x{info['sum16']:04X})! "
                    "If size > 1 MB, make sure Phase 5 firmware is flashed, or rerun with Stop Service enabled."
                )

            if not no_switch:
                _prog("switch", 97.0, sz, 0.0, "Switching LCD to Custom Profile (CMD 0x70)")
                pkt_70 = bytearray(64)
                pkt_70[0] = 0xD0
                pkt_70[1] = 0x70
                pkt_70[2] = 0x01  # Custom Profile
                pkt_70[3] = 0x00
                _hid_write_64(h_hid2, bytes(pkt_70), timeout_ms=1000)
                _log("CMD 0x70 sent -> LCD switched to Custom Profile (0x08400004).")
        finally:
            kernel32.CloseHandle(h_hid2)
    finally:
        if stopped_svc:
            _prog("service_start", 99.0, sz, 0.0, "Restarting MSI_Center_Service")
            _log("Restarting MSI_Center_Service...")
            subprocess.run(
                ["powershell", "-NoProfile", "-Command", "Start-Service -Name 'MSI_Center_Service'"],
                capture_output=True,
                check=False,
                creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
            )

    _prog("done", 100.0, sz, 0.0, "UPLOAD COMPLETED & VERIFIED!")
    _log("UPLOAD COMPLETED & VERIFIED!")
    return info


def cmd_upload(args):
    data, info = _audit_media_file(args.file)
    sz = info["size"]
    print(
        f"File: {args.file}\n"
        f"Type: {info['kind']}, Size: {sz:,} B ({sz / 1024:.1f} KB, {sz / (1024*1024):.2f} MiB), "
        f"Sum16: 0x{info['sum16']:04X}"
    )
    if "width" in info:
        if info["kind"] == "K360S":
            bus_str = "64 MHz 16-bit PDMA" if info.get("use_64mhz") else "48 MHz 16-bit PDMA"
            print(
                f"K360S: {info['width']}x{info['height']}, {info['frames']} frames, "
                f"{info.get('est_fps', 0)} fps, dirty={info.get('avg_dirty_pct', 100)}%, {bus_str} (Phase 8 required)"
            )
        else:
            print(f"GIF : {info['width']}x{info['height']}, {info['frames']} frames")
            if info["frames"] > 1024:
                print("INFO: Frame count > 1024 exceeds Patch 4 O(1) index table; playback will use legacy scan fallback.")
        if info["width"] > 320 or info["height"] > 320 or min(info["width"], info["height"]) > 240:
            print("WARNING: Media exceeds 240x320 / 320x240 K360 LCD dimensions!", file=sys.stderr)
    if sz > LEGACY_MAX_BYTES:
        print("INFO: File > 1 MB (1,048,572 B) -- requires Phase 5 firmware (0x08400000 10 MB slot).")

    upload_bytes_to_k360(
        data,
        info=info,
        stop_service=args.stop_service,
        no_switch=args.no_switch,
        erase_ms_per_block=args.erase_ms_per_block,
        pace_ms=args.pace_ms,
    )
    return 0


def main():
    ap = argparse.ArgumentParser(description="K360 Standalone Custom GIF Uploader (up to 10 MB on Phase 5)")
    ap.add_argument("--probe", action="store_true", help="Read-only check of MI_01 HID and MI_00 WinUSB endpoints")
    ap.add_argument("--file", type=str, help="Path to GIF89a/GIF87a/BMP/K360S file to upload (up to 10,485,756 B)")
    ap.add_argument("--no-switch", action="store_true", help="Upload without sending CMD 0x70 display switch")
    ap.add_argument("--stop-service", action="store_true", help="Stop/restart MSI_Center_Service around upload (Admin)")
    ap.add_argument("--erase-ms-per-block", type=int, default=350, help="Wait ms per 64KB block erase after 0xC0 (default 350)")
    ap.add_argument("--pace-ms", type=float, default=0.0, help="Optional extra delay ms between 60B Bulk chunks")
    args = ap.parse_args()

    if args.probe:
        sys.exit(cmd_probe())
    if args.file:
        sys.exit(cmd_upload(args))
    ap.print_help()
    sys.exit(1)


if __name__ == "__main__":
    main()
