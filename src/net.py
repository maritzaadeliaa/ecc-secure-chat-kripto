# src/net.py
import os
import struct
import threading

MAX_FRAME = 32 * 1024 * 1024      # batas ukuran frame (32 MB)


def send_frame(sock, data: bytes):
    sock.sendall(struct.pack(">I", len(data)) + data)


def _recv_exact(sock, n: int) -> bytes:
    buf = b""
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise ConnectionError("koneksi ditutup")
        buf += chunk
    return buf


def recv_frame(sock) -> bytes:
    (length,) = struct.unpack(">I", _recv_exact(sock, 4))
    if length > MAX_FRAME:
        raise ValueError("frame terlalu besar")
    return _recv_exact(sock, length)


def _receiver(sock, channel, out_dir, peer_name):
    os.makedirs(out_dir, exist_ok=True)
    try:
        while True:
            pt = channel.decrypt(recv_frame(sock))
            kind, body = pt[:1], pt[1:]
            if kind == b"M":
                print(f"\n[{peer_name}] {body.decode('utf-8', 'replace')}")
            elif kind == b"F":
                name_len = struct.unpack(">H", body[:2])[0]
                name = os.path.basename(body[2:2 + name_len].decode("utf-8", "replace"))
                path = os.path.join(out_dir, name or "file.bin")
                with open(path, "wb") as f:
                    f.write(body[2 + name_len:])
                print(f"\n[{peer_name}] file diterima -> {path}")
    except ConnectionError:
        print(f"\n[!] {peer_name} menutup koneksi.")
    except Exception as e:
        import traceback
        traceback.print_exc()
        print(f"\n[!] sesi berakhir: {type(e).__name__}: {e}")
    finally:
        try:
            sock.close()
        except OSError:
            pass
        os._exit(0)      # keluar paksa agar tidak menggantung di input()


def run_chat(sock, channel, out_dir="received", peer_name="peer"):
    threading.Thread(target=_receiver, args=(sock, channel, out_dir, peer_name),
                     daemon=True).start()
    print("Terhubung & terenkripsi. Ketik pesan, '/send <path>' kirim file, '/quit' keluar.")
    try:
        while True:
            line = input("> ").strip()
            if not line:
                continue
            if line == "/quit":
                break
            if line.startswith("/send "):
                path = line[6:].strip().strip('"')
                try:
                    with open(path, "rb") as f:
                        data = f.read()
                except OSError as e:
                    print(f"[!] gagal membaca file: {e}")
                    continue
                name = os.path.basename(path).encode()
                payload = b"F" + struct.pack(">H", len(name)) + name + data
            else:
                payload = b"M" + line.encode()
            send_frame(sock, channel.encrypt(payload))
    except (EOFError, KeyboardInterrupt):
        print("\n[!] input dihentikan")
    except Exception:
        import traceback
        traceback.print_exc()
    finally:
        sock.close()