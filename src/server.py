# src/server.py
# Jalankan dari root repo: python -m src.server --key keys/bob.key --peer keys/alice.pub
import argparse
import socket
from cryptography.exceptions import InvalidSignature

from src.keys import load_private, load_public
from src.handshake import responder_respond
from src.net import send_frame, recv_frame, run_chat


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--host", default="127.0.0.1")
    ap.add_argument("--port", type=int, default=5000)
    ap.add_argument("--key", required=True, help="private key identitas server")
    ap.add_argument("--peer", required=True, help="public key client yang dipercaya")
    args = ap.parse_args()

    priv, peer_pub = load_private(args.key), load_public(args.peer)
    with socket.socket() as srv:
        srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        srv.bind((args.host, args.port))
        srv.listen(1)
        print(f"Server menunggu di {args.host}:{args.port} ...")
        conn, addr = srv.accept()
        print("Koneksi dari", addr)
        try:
            msg1 = recv_frame(conn)
            channel, msg2 = responder_respond(priv, peer_pub, msg1)
            send_frame(conn, msg2)
        except (InvalidSignature, ValueError) as e:
            print("[!] Handshake DITOLAK:", type(e).__name__)
            conn.close()
            return
        run_chat(conn, channel, out_dir="received_server", peer_name="client")


if __name__ == "__main__":
    main()