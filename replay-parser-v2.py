#!/usr/bin/env python3
import sys
import struct
import lzma
import json
import argparse

# Constantes do Engine
REPLAY_YRP1 = 0x31707279
REPLAY_YRPX = 0x58707279

REPLAY_COMPRESSED = 0x1
REPLAY_TAG = 0x2
REPLAY_SINGLE_MODE = 0x8
REPLAY_NEWREPLAY = 0x20
REPLAY_64BIT_DUELFLAG = 0x100
REPLAY_EXTENDED_HEADER = 0x200

MSG_WIN = 0x5

def decompress_yrp_lzma(props, compressed_payload):
    """
    Descomprime o payload LZMA tratando a flag de EOF do LZMA Alone.
    """
    # Monta o cabeçalho no padrão LZMA Alone de 13 bytes:
    # 5 bytes de propriedades + 8 bytes do tamanho original (Uncompressed Size)
    lzma_header = props[:5] + struct.pack('<Q', 0xFFFFFFFFFFFFFFFF)
    stream = lzma_header + compressed_payload

    # Tenta descompressão direta de uma só vez (Formato LZMA_ALONE)
    try:
        return lzma.decompress(stream, format=lzma.FORMAT_ALONE)
    except lzma.LZMAError:
        pass

    # Fallback via stream com tratamento de EOF
    decompressor = lzma.LZMADecompressor(format=lzma.FORMAT_ALONE)
    out_data = bytearray()
    try:
        out_data = bytearray(decompressor.decompress(stream))
    except lzma.LZMAError:
        # Pega qualquer dado parcial acumulado antes do erro de stream
        pass
    
    return bytes(out_data)

def parse_yrp_buffer(buf):
    if len(buf) < 32:
        return {"error": "Buffer muito curto"}

    # Lê o cabeçalho base
    id_magic, version, flag, timestamp, datasize, hash_val = struct.unpack('<6I', buf[:24])
    props = buf[24:32]

    offset = 32
    seed = [timestamp]

    if flag & REPLAY_EXTENDED_HEADER:
        if len(buf) >= offset + 40:
            header_version = struct.unpack_from('<Q', buf, offset)[0]
            offset += 8
            seed = list(struct.unpack_from('<4Q', buf, offset))
            offset += 32

    # Descompressão do payload
    if flag & REPLAY_COMPRESSED:
        uncompressed = decompress_yrp_lzma(props, buf[offset:])
        data = uncompressed + b'\x00' * 32
    else:
        data = buf[offset:] + b'\x00' * 32

    ptr = 0
    players = []
    home_count, opposing_count = 1, 1

    # Extração dos Nomes dos Jogadores
    try:
        if flag & REPLAY_SINGLE_MODE:
            if ptr + 80 <= len(data):
                name1 = data[ptr:ptr+40].decode('utf-16le', errors='ignore').split('\x00')[0]
                ptr += 40
                name2 = data[ptr:ptr+40].decode('utf-16le', errors='ignore').split('\x00')[0]
                ptr += 40
                players = [name1, name2]
        else:
            if flag & REPLAY_NEWREPLAY and ptr + 4 <= len(data):
                home_count = struct.unpack_from('<I', data, ptr)[0]
                ptr += 4
            elif flag & REPLAY_TAG:
                home_count = 2

            for _ in range(home_count):
                if ptr + 40 <= len(data):
                    players.append(data[ptr:ptr+40].decode('utf-16le', errors='ignore').split('\x00')[0])
                    ptr += 40

            if flag & REPLAY_NEWREPLAY and ptr + 4 <= len(data):
                opposing_count = struct.unpack_from('<I', data, ptr)[0]
                ptr += 4
            elif flag & REPLAY_TAG:
                opposing_count = 2

            for _ in range(opposing_count):
                if ptr + 40 <= len(data):
                    players.append(data[ptr:ptr+40].decode('utf-16le', errors='ignore').split('\x00')[0])
                    ptr += 40

        # Pula Parâmetros
        if id_magic == REPLAY_YRP1: 
            ptr += 12 
        ptr += 8 if flag & REPLAY_64BIT_DUELFLAG else 4

        if (flag & REPLAY_SINGLE_MODE) and id_magic == REPLAY_YRP1 and ptr + 2 <= len(data):
            slen = struct.unpack_from('<H', data, ptr)[0]
            ptr += 2 + slen

        decks = []
        winner = None

        if id_magic == REPLAY_YRP1:
            for _ in range(home_count + opposing_count):
                if ptr + 4 <= len(data):
                    main_count = struct.unpack_from('<I', data, ptr)[0]
                    ptr += 4
                    if ptr + (4 * main_count) <= len(data):
                        main_deck = list(struct.unpack_from(f'<{main_count}I', data, ptr))
                        ptr += 4 * main_count
                        
                        if ptr + 4 <= len(data):
                            extra_count = struct.unpack_from('<I', data, ptr)[0]
                            ptr += 4
                            if ptr + (4 * extra_count) <= len(data):
                                extra_deck = list(struct.unpack_from(f'<{extra_count}I', data, ptr))
                                ptr += 4 * extra_count
                                decks.append({"main": main_deck, "extra": extra_deck})
            
        elif id_magic == REPLAY_YRPX:
            while ptr + 5 <= len(data):
                msg = data[ptr]
                ptr += 1
                length = struct.unpack_from('<I', data, ptr)[0]
                ptr += 4
                
                if ptr + length > len(data): 
                    break
                packet_data = data[ptr:ptr+length]
                ptr += length

                if msg == MSG_WIN and len(packet_data) >= 1:
                    win_val = packet_data[0]
                    if win_val == 2: 
                        winner = "Draw"
                    elif win_val == 0: 
                        winner = players[0] if len(players) > 0 else "Player 1"
                    elif win_val == 1: 
                        idx = home_count if len(players) > home_count else 0
                        winner = players[idx]
                elif packet_data.startswith(b'yrp1'):
                    embedded_res = parse_yrp_buffer(packet_data)
                    if "decks" in embedded_res:
                        decks = embedded_res['decks']
    except Exception:
        pass # Retorna o que foi possível parsear até onde o buffer permitir

    return {
        "seed": seed,
        "players": players,
        "decks": decks,
        "winner": winner
    }

def main():
    parser = argparse.ArgumentParser(description="Extrai JSON de replays EDOPro")
    parser.add_argument("--file", help="Caminho para o arquivo .yrpX / .yrp1")
    args = parser.parse_args()

    try:
        if args.file:
            with open(args.file, "rb") as f:
                buf = f.read()
        else:
            buf = sys.stdin.buffer.read()
        result = parse_yrp_buffer(buf)
        print(json.dumps(result, indent=2, ensure_ascii=False))
    except Exception as e:
        print(json.dumps({"error": str(e)}))
        sys.exit(1)

if __name__ == "__main__":
    main()