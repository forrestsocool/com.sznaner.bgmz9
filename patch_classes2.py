import sys, os, struct, hashlib, zlib

def patch_dex(dex_path):
    if not os.path.exists(dex_path):
        print(f"Error: {dex_path} does not exist!")
        return False
        
    with open(dex_path, 'rb') as f:
        data = bytearray(f.read())

    string_ids_size, string_ids_off = struct.unpack('<II', data[56:64])
    type_ids_size, type_ids_off = struct.unpack('<II', data[64:72])
    proto_ids_size, proto_ids_off = struct.unpack('<II', data[72:80])
    field_ids_size, field_ids_off = struct.unpack('<II', data[80:88])
    method_ids_size, method_ids_off = struct.unpack('<II', data[88:96])
    class_defs_size, class_defs_off = struct.unpack('<II', data[96:104])

    def read_uleb128(offset):
        result = 0
        shift = 0
        while True:
            byte = data[offset]
            offset += 1
            result |= (byte & 0x7f) << shift
            if (byte & 0x80) == 0:
                break
            shift += 7
        return result, offset

    def get_string(idx):
        if idx >= string_ids_size: return ''
        str_data_off = struct.unpack('<I', data[string_ids_off + idx * 4 : string_ids_off + idx * 4 + 4])[0]
        u16_len, s_off = read_uleb128(str_data_off)
        null_pos = data.find(b'\x00', s_off)
        return data[s_off:null_pos].decode('utf-8', errors='ignore') if null_pos != -1 else ''

    def get_type_name(idx):
        if idx >= type_ids_size: return ''
        return get_string(struct.unpack('<I', data[type_ids_off + idx * 4 : type_ids_off + idx * 4 + 4])[0])

    def get_method_info(idx):
        if idx >= method_ids_size: return '', ''
        class_idx, proto_idx, name_idx = struct.unpack('<HHI', data[method_ids_off + idx * 8 : method_ids_off + idx * 8 + 8])
        return get_type_name(class_idx), get_string(name_idx)

    target_insns_off = None
    for c_idx in range(class_defs_size):
        c_off = class_defs_off + c_idx * 32
        class_type_idx = struct.unpack('<I', data[c_off:c_off+4])[0]
        class_data_off = struct.unpack('<I', data[c_off+24:c_off+28])[0]
        cname = get_type_name(class_type_idx)
        if cname != 'Lcom/sznaner/bgmz9/base/activity/BaseActivity;':
            continue
        
        ptr = class_data_off
        s_size, ptr = read_uleb128(ptr)
        i_size, ptr = read_uleb128(ptr)
        d_size, ptr = read_uleb128(ptr)
        v_size, ptr = read_uleb128(ptr)
        
        for _ in range(s_size + i_size):
            _, ptr = read_uleb128(ptr)
            _, ptr = read_uleb128(ptr)
            
        for _ in range(d_size):
            _, ptr = read_uleb128(ptr)
            _, ptr = read_uleb128(ptr)
            _, ptr = read_uleb128(ptr)
            
        method_idx = 0
        for _ in range(v_size):
            diff, ptr = read_uleb128(ptr)
            method_idx += diff
            _, ptr = read_uleb128(ptr)
            code_off, ptr = read_uleb128(ptr)
            cls_type, m_name = get_method_info(method_idx)
            if m_name == 'safe_check':
                target_insns_off = code_off + 16
                break

    if target_insns_off is None:
        print("ERROR: safe_check method not found!")
        return False

    print(f"Patching safe_check at offset 0x{target_insns_off:x}")
    # Check if already patched
    if data[target_insns_off] == 0x0e and data[target_insns_off + 1] == 0x00:
        print("safe_check is already patched with return-void.")
    else:
        # Replace first instruction with return-void (0x0e 0x00)
        data[target_insns_off] = 0x0e
        data[target_insns_off + 1] = 0x00

    # Recalculate SHA-1 (bytes 12-31, covers 32..end)
    sha1 = hashlib.sha1(data[32:]).digest()
    data[12:32] = sha1

    # Recalculate Adler32 checksum (bytes 8-11, covers 12..end)
    adler32 = zlib.adler32(data[12:]) & 0xffffffff
    data[8:12] = struct.pack('<I', adler32)

    with open(dex_path, 'wb') as f:
        f.write(data)

    print("Successfully patched classes2.dex and updated SHA1/Adler32 checksums.")
    return True

if __name__ == '__main__':
    root_dir = os.path.dirname(os.path.abspath(__file__))
    dex = os.path.join(root_dir, 'classes2.dex')
    patch_dex(dex)
