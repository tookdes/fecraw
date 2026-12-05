#ifndef FECRAW_CONFIG_H_
#define FECRAW_CONFIG_H_

#include <string>
#include <map>
#include <vector>
#include <fstream>
#include <cstring>
#include <cstdlib>
#include <cstdio>
#include <cctype>

enum fecraw_codec_t {
    FECRAW_CODEC_RS = 0,
    FECRAW_CODEC_RLNC = 1,
    FECRAW_CODEC_AUTO = 2
};

static inline const char *fecraw_codec_name(int codec) {
    if (codec == FECRAW_CODEC_RS) return "rs";
    if (codec == FECRAW_CODEC_RLNC) return "rlnc";
    if (codec == FECRAW_CODEC_AUTO) return "auto";
    return "unknown";
}

struct fecraw_config_t {
    // general
    int is_server;          // 0=client 1=server
    char key[1000];

    // network (raw transport)
    char listen_addr[100];
    int listen_port;
    char remote_addr[100];
    int remote_port;
    int raw_mode;           // 0=faketcp, 1=udp, 2=icmp
    int cipher_mode;        // 0=aes128cfb, 1=aes128cbc, 2=xor, 3=none, 4=aes256gcm, 5=chacha20poly1305, 6=auto
    int auth_mode;          // 0=hmac_sha1, 1=md5, 2=crc32, 3=simple, 4=none (auto-none for AEAD ciphers)

    // vpn
    char subnet[32];
    char tun_dev[32];
    int tun_mtu;
    int mssfix;
    int persist_tun;
    int manual_set_tun;

    // fec
    int fec_mode;           // UDPspeeder RS mode: 0=blob, 1=per-packet
    char fec_str[64];       // base redundancy, e.g. "20:10"
    int fec_timeout;        // ms
    int fec_mtu;
    int disable_fec;
    int fec_adaptive;       // 1=enable erasure-aware redundancy planner
    int fec_codec;          // fecraw_codec_t: rs / rlnc / auto
    int rlnc_window;        // source symbols retained by sliding-window RLNC
    int small_packet_threshold; // bytes; packets below bypass FEC (0=disabled)
    int small_packet_redundancy; // base redundancy for small packets

    // advanced (raw)
    int seq_mode;
    int auto_iptables;
    int keep_reconnect;
    int log_level;
    int disable_anti_replay;
    int disable_bpf;
    int socket_buf_size;
    int hb_mode;
    int hb_len;
    int enable_pacing;      // 1=enable erasure-aware pacing
    long long max_bandwidth; // bytes/s hard cap (0=unlimited)

    fecraw_config_t() {
        is_server = -1;
        strcpy(key, "");
        strcpy(listen_addr, "0.0.0.0");
        listen_port = 4096;
        strcpy(remote_addr, "");
        remote_port = 4096;
        raw_mode = 0;
        // Match --help and generated configs: authenticated AEAD by default.
        cipher_mode = 4; // aes256gcm
        auth_mode = 4;   // none; AEAD provides authentication

        strcpy(subnet, "10.22.22.0");
        strcpy(tun_dev, "");
        tun_mtu = 1380;
        mssfix = 1300;
        persist_tun = 0;
        manual_set_tun = 0;

        fec_mode = 0;
        strcpy(fec_str, "20:10");
        fec_timeout = 8;
        fec_mtu = 1250;
        disable_fec = 0;
        fec_adaptive = 0;
        fec_codec = FECRAW_CODEC_RS;
        rlnc_window = 64;
        small_packet_threshold = 0;
        small_packet_redundancy = 2;

        seq_mode = 3;
        auto_iptables = 1;
        keep_reconnect = 1;
        log_level = 4;
        disable_anti_replay = 0;
        disable_bpf = 0;
        socket_buf_size = 1024;
        hb_mode = 1;
        hb_len = 1200;
        enable_pacing = 0;
        max_bandwidth = 0;
    }
};

static inline std::string trim_ws(const std::string &s) {
    size_t start = s.find_first_not_of(" \t\r\n");
    if (start == std::string::npos) return "";
    size_t end = s.find_last_not_of(" \t\r\n");
    return s.substr(start, end - start + 1);
}

static inline std::string strip_quotes(const std::string &s) {
    if (s.size() >= 2 && s.front() == '"' && s.back() == '"')
        return s.substr(1, s.size() - 2);
    return s;
}

static inline std::string strip_inline_comment(const std::string &s) {
    bool in_quote = false;
    bool escaped = false;
    for (size_t i = 0; i < s.size(); ++i) {
        char c = s[i];
        if (escaped) {
            escaped = false;
            continue;
        }
        if (in_quote && c == '\\') {
            escaped = true;
            continue;
        }
        if (c == '"') {
            in_quote = !in_quote;
            continue;
        }
        if (!in_quote && c == '#')
            return trim_ws(s.substr(0, i));
    }
    return trim_ws(s);
}

static inline std::string to_lower_ascii(std::string s) {
    for (size_t i = 0; i < s.size(); ++i)
        s[i] = (char)std::tolower((unsigned char)s[i]);
    return s;
}

static inline int parse_bool_like(const std::string &raw, int &out) {
    std::string v = to_lower_ascii(trim_ws(raw));
    if (v == "1" || v == "true" || v == "yes" || v == "on") {
        out = 1;
        return 0;
    }
    if (v == "0" || v == "false" || v == "no" || v == "off") {
        out = 0;
        return 0;
    }
    return -1;
}

static inline int parse_fec_codec(const std::string &raw, int &out) {
    std::string v = to_lower_ascii(trim_ws(raw));
    if (v == "rs") out = FECRAW_CODEC_RS;
    else if (v == "rlnc" || v == "window-rlnc" || v == "window_rlnc") out = FECRAW_CODEC_RLNC;
    else if (v == "auto") out = FECRAW_CODEC_AUTO;
    else return -1;
    return 0;
}

static inline void copy_cfg_string(char *dst, size_t cap, const std::string &src) {
    if (cap == 0) return;
    snprintf(dst, cap, "%s", src.c_str());
}

static inline int parse_cfg_bool(const std::string &val, const char *name, int &out) {
    if (parse_bool_like(val, out) == 0) return 0;
    fprintf(stderr, "Invalid boolean for %s: %s\n", name, val.c_str());
    return -1;
}

static int parse_toml_config(const char *path, fecraw_config_t &cfg) {
    std::ifstream f(path);
    if (!f.is_open()) return -1;

    std::string line, section;
    while (std::getline(f, line)) {
        line = strip_inline_comment(line);
        if (line.empty() || line[0] == '#') continue;

        if (line[0] == '[') {
            size_t end = line.find(']');
            if (end != std::string::npos)
                section = line.substr(1, end - 1);
            continue;
        }

        size_t eq = line.find('=');
        if (eq == std::string::npos) continue;

        std::string key = trim_ws(line.substr(0, eq));
        std::string val = strip_inline_comment(line.substr(eq + 1));
        val = strip_quotes(val);

        if (section == "general") {
            if (key == "mode") {
                if (val == "server") cfg.is_server = 1;
                else if (val == "client") cfg.is_server = 0;
                else {
                    fprintf(stderr, "Invalid mode in [general]: %s (expected server/client)\n", val.c_str());
                    return -1;
                }
            }
            else if (key == "key") copy_cfg_string(cfg.key, sizeof(cfg.key), val);
        }
        else if (section == "network") {
            if (key == "listen") {
                size_t colon = val.rfind(':');
                if (colon != std::string::npos) {
                    copy_cfg_string(cfg.listen_addr, sizeof(cfg.listen_addr), val.substr(0, colon));
                    cfg.listen_port = atoi(val.substr(colon + 1).c_str());
                }
            }
            else if (key == "remote") {
                size_t colon = val.rfind(':');
                if (colon != std::string::npos) {
                    copy_cfg_string(cfg.remote_addr, sizeof(cfg.remote_addr), val.substr(0, colon));
                    cfg.remote_port = atoi(val.substr(colon + 1).c_str());
                }
            }
            else if (key == "raw_mode") {
                if (val == "faketcp") cfg.raw_mode = 0;
                else if (val == "udp") cfg.raw_mode = 1;
                else if (val == "icmp") cfg.raw_mode = 2;
                else {
                    fprintf(stderr, "Invalid raw_mode: %s (expected faketcp/udp/icmp)\n", val.c_str());
                    return -1;
                }
            }
            else if (key == "cipher") {
                if (val == "aes128cfb") cfg.cipher_mode = 0;
                else if (val == "aes128cbc") cfg.cipher_mode = 1;
                else if (val == "xor") cfg.cipher_mode = 2;
                else if (val == "none") cfg.cipher_mode = 3;
                else if (val == "aes256gcm") cfg.cipher_mode = 4;
                else if (val == "chacha20poly1305") cfg.cipher_mode = 5;
                else if (val == "auto") cfg.cipher_mode = 6;
                else {
                    fprintf(stderr, "Invalid cipher: %s\n", val.c_str());
                    return -1;
                }
            }
            else if (key == "auth") {
                if (val == "hmac_sha1") cfg.auth_mode = 0;
                else if (val == "md5") cfg.auth_mode = 1;
                else if (val == "crc32") cfg.auth_mode = 2;
                else if (val == "simple") cfg.auth_mode = 3;
                else if (val == "none") cfg.auth_mode = 4;
                else {
                    fprintf(stderr, "Invalid auth mode: %s\n", val.c_str());
                    return -1;
                }
            }
        }
        else if (section == "vpn") {
            if (key == "subnet") copy_cfg_string(cfg.subnet, sizeof(cfg.subnet), val);
            else if (key == "tun_dev") copy_cfg_string(cfg.tun_dev, sizeof(cfg.tun_dev), val);
            else if (key == "tun_mtu") cfg.tun_mtu = atoi(val.c_str());
            else if (key == "mssfix") cfg.mssfix = atoi(val.c_str());
            else if (key == "persist_tun") {
                if (parse_cfg_bool(val, "vpn.persist_tun", cfg.persist_tun) != 0) return -1;
            }
            else if (key == "manual_set_tun") {
                if (parse_cfg_bool(val, "vpn.manual_set_tun", cfg.manual_set_tun) != 0) return -1;
            }
        }
        else if (section == "fec") {
            if (key == "mode") cfg.fec_mode = atoi(val.c_str());
            else if (key == "fec") copy_cfg_string(cfg.fec_str, sizeof(cfg.fec_str), val);
            else if (key == "timeout") cfg.fec_timeout = atoi(val.c_str());
            else if (key == "mtu") cfg.fec_mtu = atoi(val.c_str());
            else if (key == "codec") {
                if (parse_fec_codec(val, cfg.fec_codec) != 0) {
                    fprintf(stderr, "Invalid FEC codec: %s (expected rs/rlnc/auto)\n", val.c_str());
                    return -1;
                }
            }
            else if (key == "rlnc_window") cfg.rlnc_window = atoi(val.c_str());
            else if (key == "adaptive") {
                if (parse_cfg_bool(val, "fec.adaptive", cfg.fec_adaptive) != 0) return -1;
            }
            else if (key == "disable_fec") {
                if (parse_cfg_bool(val, "fec.disable_fec", cfg.disable_fec) != 0) return -1;
            }
            else if (key == "small_packet_threshold") cfg.small_packet_threshold = atoi(val.c_str());
            else if (key == "small_packet_redundancy") cfg.small_packet_redundancy = atoi(val.c_str());
        }
        else if (section == "advanced") {
            if (key == "seq_mode") cfg.seq_mode = atoi(val.c_str());
            else if (key == "auto_iptables") {
                if (parse_cfg_bool(val, "advanced.auto_iptables", cfg.auto_iptables) != 0) return -1;
            }
            else if (key == "keep_reconnect") {
                if (parse_cfg_bool(val, "advanced.keep_reconnect", cfg.keep_reconnect) != 0) return -1;
            }
            else if (key == "log_level") cfg.log_level = atoi(val.c_str());
            else if (key == "disable_anti_replay") {
                if (parse_cfg_bool(val, "advanced.disable_anti_replay", cfg.disable_anti_replay) != 0) return -1;
            }
            else if (key == "disable_bpf") {
                if (parse_cfg_bool(val, "advanced.disable_bpf", cfg.disable_bpf) != 0) return -1;
            }
            else if (key == "socket_buf_size") cfg.socket_buf_size = atoi(val.c_str());
            else if (key == "hb_mode") cfg.hb_mode = atoi(val.c_str());
            else if (key == "hb_len") cfg.hb_len = atoi(val.c_str());
            else if (key == "enable_pacing") {
                if (parse_cfg_bool(val, "advanced.enable_pacing", cfg.enable_pacing) != 0) return -1;
            }
            else if (key == "max_bandwidth") cfg.max_bandwidth = atoll(val.c_str());
        }
    }

    if (cfg.rlnc_window < 4) cfg.rlnc_window = 4;
    if (cfg.rlnc_window > 256) cfg.rlnc_window = 256;
    if (cfg.seq_mode < 0 || cfg.seq_mode > 4) {
        fprintf(stderr, "Invalid seq_mode: %d (expected 0..4)\n", cfg.seq_mode);
        return -1;
    }
    if (cfg.socket_buf_size <= 0 || cfg.hb_len < 0 || cfg.tun_mtu <= 0 ||
        cfg.fec_mtu <= 0 || cfg.mssfix < 0) {
        fprintf(stderr, "Invalid size in configuration\n");
        return -1;
    }
    if (cfg.is_server < 0) {
        fprintf(stderr, "Missing [general] mode = \"server\" or \"client\"\n");
        return -1;
    }
    return 0;
}

static void generate_default_config(const char *path, int is_server) {
    FILE *f = fopen(path, "w");
    if (!f) return;
    fprintf(f, "[general]\n");
    fprintf(f, "mode = \"%s\"\n", is_server ? "server" : "client");
    fprintf(f, "key = \"change_me\"\n\n");
    fprintf(f, "[network]\n");
    if (is_server) {
        fprintf(f, "listen = \"0.0.0.0:4096\"\n");
    } else {
        fprintf(f, "listen = \"0.0.0.0:3333\"\n");
        fprintf(f, "remote = \"YOUR_SERVER_IP:4096\"\n");
    }
    fprintf(f, "raw_mode = \"faketcp\"\n");
    fprintf(f, "cipher = \"aes256gcm\"        # aes128cbc, aes128cfb, xor, none, aes256gcm, chacha20poly1305, auto\n");
    fprintf(f, "auth = \"none\"               # auto-none for AEAD ciphers (aes256gcm/chacha20poly1305)\n\n");
    fprintf(f, "[vpn]\n");
    fprintf(f, "subnet = \"10.22.22.0\"\n");
    fprintf(f, "tun_dev = \"tun0\"\n");
    fprintf(f, "tun_mtu = 1380\n");
    fprintf(f, "mssfix = 1300\n");
    fprintf(f, "persist_tun = false\n");
    fprintf(f, "manual_set_tun = false\n\n");
    fprintf(f, "[fec]\n");
    fprintf(f, "codec = \"rs\"                # rs, rlnc, auto\n");
    fprintf(f, "mode = 0\n");
    fprintf(f, "fec = \"20:10\"               # base data:repair ratio for both codecs\n");
    fprintf(f, "timeout = 8\n");
    fprintf(f, "mtu = 1250\n");
    fprintf(f, "rlnc_window = 64              # 4..256 source symbols\n");
    fprintf(f, "adaptive = false             # Queqiao-style erasure-aware redundancy\n");
    fprintf(f, "disable_fec = false\n");
    fprintf(f, "small_packet_threshold = 0   # bytes; 0=disabled, 256=recommended for SSH/gaming\n");
    fprintf(f, "small_packet_redundancy = 2  # base redundancy for small packets\n\n");
    fprintf(f, "[advanced]\n");
    fprintf(f, "seq_mode = 3\n");
    fprintf(f, "auto_iptables = true\n");
    fprintf(f, "keep_reconnect = true\n");
    fprintf(f, "log_level = 4\n");
    fprintf(f, "disable_anti_replay = false\n");
    fprintf(f, "disable_bpf = false\n");
    fprintf(f, "socket_buf_size = 1024       # KiB\n");
    fprintf(f, "hb_mode = 1\n");
    fprintf(f, "hb_len = 1200\n");
    fprintf(f, "enable_pacing = false        # erasure-aware BBR-lite traffic shaping\n");
    fprintf(f, "max_bandwidth = 0            # bytes/s hard cap after pacing bootstrap\n");
    fclose(f);
}

#endif
