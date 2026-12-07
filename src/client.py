# src/client.py
# python -m src.client --key keys/alice.key --peer keys/bob.pub
import argparse
import socket
from cryptography.exceptions import InvalidSignature

from src.keys import load_private, load_public
from src.handshake import initiator_start, initiator_finish
from src.net import send_frame, recv_frame, run_chat


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--host", default="127.0.0.1")
    ap.add_argument("--port", type=int, default=5000)
    ap.add_argument("--key", required=True, help="private key identitas client")
    ap.add_argument("--peer", required=True, help="public key server yang dipercaya")
    args = ap.parse_args()

    priv, peer_pub = load_private(args.key), load_public(args.peer)
    sock = socket.create_connection((args.host, args.port))
    try:
        eph, msg1 = initiator_start(priv)
        send_frame(sock, msg1)
        msg2 = recv_frame(sock)
        channel = initiator_finish(eph, peer_pub, msg1, msg2)
    except (InvalidSignature, ValueError, ConnectionError) as e:
        print("[!] Handshake GAGAL: server menolak identitas kita atau koneksi diputus "
              f"({type(e).__name__})")
        sock.close()
        return
    run_chat(sock, channel, out_dir="received_client", peer_name="server")


if __name__ == "__main__":
    main()