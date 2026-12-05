/*
 * fecraw - Unified FEC VPN + TCP Disguise Tool
 *
 * Merges tinyfecVPN (TUN + FEC) with udp2raw (raw socket TCP disguise)
 * into a single binary.
 *
 * Architecture:
 *   Thread 1: App -> TUN -> FEC encode -> socketpair -> Thread 2
 *   Thread 2: socketpair -> AES encrypt -> fakeTCP wrap -> raw socket -> network
 *   (and reverse for incoming)
 *
 * Symbol isolation: udp2raw is compiled as libudp2raw_raw.so with hidden
 * visibility and accessed only through the exported raw_api.h C ABI.
 */

#include "common.h"
#include "misc.h"
#include "fd_manager.h"
#include "delay_manager.h"

#include "fecraw_config.h"
#include "packet.h"
#include "raw_api.h"

#include <getopt.h>
#include <signal.h>

#if defined(__aarch64__) && defined(__linux__)
#include <sys/auxv.h>
#include <asm/hwcap.h>
#endif

#ifdef __x86_64__
#include <cpuid.h>
static int detect_aesni() {
    unsigned int eax, ebx, ecx, edx;
    __cpuid(1, eax, ebx, ecx, edx);
    return (ecx >> 25) & 1;
}
#elif defined(__aarch64__) && defined(__linux__)
static int detect_aesni() {
#ifdef HWCAP_AES
    return (getauxval(AT_HWCAP) & HWCAP_AES) != 0;
#else
    return 0;
#endif
}
#elif defined(__aarch64__)
static int detect_aesni() { return 0; }
#else
static int detect_aesni() { return 0; }
#endif

static int resolve_auto_cipher(int cipher_mode) {
    if (cipher_mode != 6) return cipher_mode;
    return detect_aesni() ? 4 : 5; // aes256gcm : chacha20poly1305
}

static const char *cipher_mode_name(int m) {
    static const char *names[] = {
        "aes128cfb", "aes128cbc", "xor", "none",
        "aes256gcm", "chacha20poly1305", "auto"
    };
    return (m >= 0 && m <= 6) ? names[m] : "unknown";
}

fecraw_config_t g_cfg;

static void print_usage() {
    printf("fecraw - Unified FEC VPN + TCP Disguise Tool\n");
    printf("  Combines tinyfecVPN + udp2raw into one binary.\n\n");
    printf("Usage:\n");
    printf("  fecraw --config <file.toml>              Load from TOML config\n");
    printf("  fecraw --gen-config-server <file.toml>   Generate server config template\n");
    printf("  fecraw --gen-config-client <file.toml>   Generate client config template\n");
    printf("  fecraw --tui                             Interactive TUI configuration\n\n");
    printf("Quick mode:\n");
    printf("  fecraw -s --listen 0.0.0.0:4096 --key passwd\n");
    printf("  fecraw -c --remote 1.2.3.4:4096 --key passwd\n\n");
    printf("Options:\n");
    printf("  -s, --server              Run as server\n");
    printf("  -c, --client              Run as client\n");
    printf("  --listen <ip:port>        Listen address\n");
    printf("  --remote <ip:port>        Remote server address\n");
    printf("  --key <string>            Encryption key\n");
    printf("  --raw-mode <mode>         faketcp(default), udp, icmp\n");
    printf("  --cipher <mode>           aes256gcm(default), aes128cbc, aes128cfb, xor, none, chacha20poly1305, auto\n");
    printf("  --auth <mode>             hmac_sha1, md5, crc32, simple, none (auto-none for AEAD)\n");
    printf("  --subnet <ip>             VPN subnet, default: 10.22.22.0\n");
    printf("  --tun-dev <name>          TUN device name\n");
    printf("  --tun-mtu <n>             TUN MTU, default: 1380\n");
    printf("  --fec <x:y>               Base data:repair ratio, default: 20:10\n");
    printf("  --fec-codec <mode>        rs(default), rlnc, auto\n");
    printf("  --rlnc-window <n>         RLNC source window 4..256, default: 64\n");
    printf("  --fec-timeout <ms>        RS FEC timeout, default: 8\n");
    printf("  --seq-mode <n>            TCP seq mode 0-4, default: 3\n");
    printf("  --auto-rule / --no-auto-rule           Enable/disable automatic iptables rules\n");
    printf("  --keep-reconnect / --no-keep-reconnect Enable/disable reconnect loop\n");
    printf("  --disable-bpf             Disable udp2raw BPF filter\n");
    printf("  --disable-anti-replay     Disable udp2raw anti-replay window\n");
    printf("  --persist-tun             Keep TUN device persistent\n");
    printf("  --manual-set-tun          Do not configure TUN addresses automatically\n");
    printf("  --mssfix <n>              TCP MSS clamp\n");
    printf("  --socket-buf-size <KiB>   Raw socket buffer size\n");
    printf("  --hb-mode <n>             Raw transport heartbeat mode\n");
    printf("  --hb-len <n>              Raw transport heartbeat payload length\n");
    printf("  --log-level <n>           0=never .. 5=debug\n");
    printf("  --adaptive-fec            Enable erasure-aware redundancy\n");
    printf("  --small-pkt <n>           Small packet threshold (bytes), 0=off\n");
    printf("  --enable-pacing           Enable erasure-aware BBR-lite pacing\n");
    printf("  --max-bandwidth <n>       Pacing bandwidth cap (bytes/s), 0=unlimited\n");
    printf("  -h, --help                Print this help\n");
}

static void apply_fec_globals(fecraw_config_t &cfg) {
    program_mode = cfg.is_server ? server_mode : client_mode;
    working_mode = tun_dev_mode;

    char addr_buf[200];
    snprintf(addr_buf, sizeof(addr_buf), "%s:%d", cfg.listen_addr, cfg.listen_port);
    local_addr.from_str(addr_buf);

    if (strlen(cfg.remote_addr) > 0) {
        snprintf(addr_buf, sizeof(addr_buf), "%s:%d", cfg.remote_addr, cfg.remote_port);
        remote_addr.from_str(addr_buf);
    }

    log_level = cfg.log_level;
    keep_reconnect = cfg.keep_reconnect;

    strncpy(sub_net, cfg.subnet, sizeof(sub_net) - 1);
    sub_net[sizeof(sub_net) - 1] = '\0';
    sub_net_uint32 = inet_addr(sub_net);

    if (strlen(cfg.tun_dev) > 0) {
        strncpy(tun_dev, cfg.tun_dev, sizeof(tun_dev) - 1);
        tun_dev[sizeof(tun_dev) - 1] = '\0';
    }

    tun_mtu = cfg.tun_mtu;
    mssfix = cfg.mssfix;
    persist_tun = cfg.persist_tun;
    manual_set_tun = cfg.manual_set_tun;
    disable_fec = cfg.disable_fec;

    {
        char fec_buf[64];
        strncpy(fec_buf, cfg.fec_str, sizeof(fec_buf) - 1);
        fec_buf[sizeof(fec_buf) - 1] = '\0';
        if (g_fec_par.rs_from_str(fec_buf) != 0) {
            if (!disable_fec) {
                mylog(log_fatal, "invalid FEC parameter: %s\n", cfg.fec_str);
                myexit(-1);
            }
            char fallback[] = "1:0";
            g_fec_par.rs_from_str(fallback);
        }
        g_fec_par.timeout = cfg.fec_timeout * 1000;
        g_fec_par.mtu = cfg.fec_mtu;
        g_fec_par.mode = cfg.fec_mode;
    }

    if (strlen(cfg.key) > 0) {
        strncpy(key_string, cfg.key, sizeof(key_string) - 1);
        key_string[sizeof(key_string) - 1] = '\0';
    }

    delay_manager.set_capacity(delay_capacity);
}

static void fill_raw_config(fecraw_config_t &cfg, raw_api_config_t &rcfg) {
    cfg.cipher_mode = resolve_auto_cipher(cfg.cipher_mode);
    if (cfg.cipher_mode == 4 || cfg.cipher_mode == 5)
        cfg.auth_mode = 4; // none

    memset(&rcfg, 0, sizeof(rcfg));
    rcfg.is_server = cfg.is_server;
    rcfg.raw_mode = cfg.raw_mode;
    rcfg.cipher_mode = cfg.cipher_mode;
    rcfg.auth_mode = cfg.auth_mode;
    rcfg.seq_mode = cfg.seq_mode;
    rcfg.auto_iptables = cfg.auto_iptables;
    rcfg.disable_anti_replay = cfg.disable_anti_replay;
    rcfg.disable_bpf_filter = cfg.disable_bpf;
    rcfg.hb_mode = cfg.hb_mode;
    rcfg.hb_len = cfg.hb_len;
    rcfg.socket_buf_size = cfg.socket_buf_size * 1024;
    rcfg.log_level = cfg.log_level;
    rcfg.keep_reconnect = cfg.keep_reconnect;

    snprintf(rcfg.key, sizeof(rcfg.key), "%s", cfg.key);

    snprintf(rcfg.local_addr, sizeof(rcfg.local_addr), "%s:%d",
             cfg.listen_addr, cfg.listen_port);
    if (strlen(cfg.remote_addr) > 0)
        snprintf(rcfg.remote_addr, sizeof(rcfg.remote_addr), "%s:%d",
                 cfg.remote_addr, cfg.remote_port);
}

static int parse_cli(int argc, char *argv[], fecraw_config_t &cfg) {
    static struct option long_options[] = {
        {"config",            required_argument, 0, 'C'},
        {"gen-config-server", required_argument, 0, 'G'},
        {"gen-config-client", required_argument, 0, 'g'},
        {"tui",               no_argument,       0, 'T'},
        {"server",            no_argument,       0, 's'},
        {"client",            no_argument,       0, 'c'},
        {"listen",            required_argument, 0, 'l'},
        {"remote",            required_argument, 0, 'r'},
        {"key",               required_argument, 0, 'k'},
        {"raw-mode",          required_argument, 0, 1},
        {"cipher",            required_argument, 0, 2},
        {"auth",              required_argument, 0, 3},
        {"subnet",            required_argument, 0, 4},
        {"tun-dev",           required_argument, 0, 5},
        {"tun-mtu",           required_argument, 0, 6},
        {"fec",               required_argument, 0, 'f'},
        {"fec-timeout",       required_argument, 0, 8},
        {"seq-mode",          required_argument, 0, 9},
        {"auto-rule",         no_argument,       0, 'a'},
        {"no-auto-rule",      no_argument,       0, 19},
        {"keep-reconnect",    no_argument,       0, 10},
        {"no-keep-reconnect", no_argument,       0, 20},
        {"disable-bpf",       no_argument,       0, 21},
        {"disable-anti-replay", no_argument,     0, 22},
        {"persist-tun",       no_argument,       0, 23},
        {"manual-set-tun",    no_argument,       0, 24},
        {"mssfix",            required_argument, 0, 25},
        {"socket-buf-size",   required_argument, 0, 26},
        {"hb-mode",           required_argument, 0, 27},
        {"hb-len",            required_argument, 0, 28},
        {"log-level",         required_argument, 0, 11},
        {"disable-fec",       no_argument,       0, 12},
        {"adaptive-fec",      no_argument,       0, 13},
        {"small-pkt",         required_argument, 0, 14},
        {"enable-pacing",     no_argument,       0, 15},
        {"max-bandwidth",     required_argument, 0, 16},
        {"fec-codec",         required_argument, 0, 17},
        {"rlnc-window",       required_argument, 0, 18},
        {"help",              no_argument,       0, 'h'},
        {NULL, 0, 0, 0}
    };

    int opt, option_index = 0;
    while ((opt = getopt_long(argc, argv, "C:G:g:Tscl:r:k:f:ah", long_options, &option_index)) != -1) {
        switch (opt) {
            case 'C':
                if (parse_toml_config(optarg, cfg) != 0) {
                    fprintf(stderr, "Failed to load config: %s\n", optarg);
                    return -1;
                }
                break;
            case 'G':
                generate_default_config(optarg, 1);
                printf("Generated server config: %s\n", optarg);
                exit(0);
            case 'g':
                generate_default_config(optarg, 0);
                printf("Generated client config: %s\n", optarg);
                exit(0);
            case 'T': return 2;
            case 's': cfg.is_server = 1; break;
            case 'c': cfg.is_server = 0; break;
            case 'l': {
                std::string s = optarg;
                size_t colon = s.rfind(':');
                if (colon != std::string::npos) {
                    snprintf(cfg.listen_addr, sizeof(cfg.listen_addr), "%s", s.substr(0, colon).c_str());
                    cfg.listen_port = atoi(s.substr(colon + 1).c_str());
                } else {
                    fprintf(stderr, "Invalid --listen: %s (expected ip:port)\n", optarg);
                    return -1;
                }
                break;
            }
            case 'r': {
                std::string s = optarg;
                size_t colon = s.rfind(':');
                if (colon != std::string::npos) {
                    snprintf(cfg.remote_addr, sizeof(cfg.remote_addr), "%s", s.substr(0, colon).c_str());
                    cfg.remote_port = atoi(s.substr(colon + 1).c_str());
                } else {
                    fprintf(stderr, "Invalid --remote: %s (expected ip:port)\n", optarg);
                    return -1;
                }
                break;
            }
            case 'k': snprintf(cfg.key, sizeof(cfg.key), "%s", optarg); break;
            case 'f': snprintf(cfg.fec_str, sizeof(cfg.fec_str), "%s", optarg); break;
            case 'a': cfg.auto_iptables = 1; break;
            case 1:
                if (strcmp(optarg, "faketcp") == 0) cfg.raw_mode = 0;
                else if (strcmp(optarg, "udp") == 0) cfg.raw_mode = 1;
                else if (strcmp(optarg, "icmp") == 0) cfg.raw_mode = 2;
                else {
                    fprintf(stderr, "Invalid --raw-mode: %s (expected faketcp/udp/icmp)\n", optarg);
                    return -1;
                }
                break;
            case 2:
                if (strcmp(optarg, "aes128cfb") == 0) cfg.cipher_mode = 0;
                else if (strcmp(optarg, "aes128cbc") == 0) cfg.cipher_mode = 1;
                else if (strcmp(optarg, "xor") == 0) cfg.cipher_mode = 2;
                else if (strcmp(optarg, "none") == 0) cfg.cipher_mode = 3;
                else if (strcmp(optarg, "aes256gcm") == 0) cfg.cipher_mode = 4;
                else if (strcmp(optarg, "chacha20poly1305") == 0) cfg.cipher_mode = 5;
                else if (strcmp(optarg, "auto") == 0) cfg.cipher_mode = 6;
                else {
                    fprintf(stderr, "Invalid --cipher: %s\n", optarg);
                    return -1;
                }
                break;
            case 3:
                if (strcmp(optarg, "hmac_sha1") == 0) cfg.auth_mode = 0;
                else if (strcmp(optarg, "md5") == 0) cfg.auth_mode = 1;
                else if (strcmp(optarg, "crc32") == 0) cfg.auth_mode = 2;
                else if (strcmp(optarg, "simple") == 0) cfg.auth_mode = 3;
                else if (strcmp(optarg, "none") == 0) cfg.auth_mode = 4;
                else {
                    fprintf(stderr, "Invalid --auth: %s\n", optarg);
                    return -1;
                }
                break;
            case 4: snprintf(cfg.subnet, sizeof(cfg.subnet), "%s", optarg); break;
            case 5: snprintf(cfg.tun_dev, sizeof(cfg.tun_dev), "%s", optarg); break;
            case 6: cfg.tun_mtu = atoi(optarg); break;
            case 8: cfg.fec_timeout = atoi(optarg); break;
            case 9: cfg.seq_mode = atoi(optarg); break;
            case 10: cfg.keep_reconnect = 1; break;
            case 11: cfg.log_level = atoi(optarg); break;
            case 12: cfg.disable_fec = 1; break;
            case 13: cfg.fec_adaptive = 1; break;
            case 14: cfg.small_packet_threshold = atoi(optarg); break;
            case 15: cfg.enable_pacing = 1; break;
            case 16: cfg.max_bandwidth = atoll(optarg); break;
            case 17: {
                int codec = FECRAW_CODEC_RS;
                if (parse_fec_codec(optarg, codec) != 0) {
                    fprintf(stderr, "Invalid --fec-codec: %s (expected rs/rlnc/auto)\n", optarg);
                    return -1;
                }
                cfg.fec_codec = codec;
                break;
            }
            case 18:
                cfg.rlnc_window = atoi(optarg);
                if (cfg.rlnc_window < 4) cfg.rlnc_window = 4;
                if (cfg.rlnc_window > 256) cfg.rlnc_window = 256;
                break;
            case 19: cfg.auto_iptables = 0; break;
            case 20: cfg.keep_reconnect = 0; break;
            case 21: cfg.disable_bpf = 1; break;
            case 22: cfg.disable_anti_replay = 1; break;
            case 23: cfg.persist_tun = 1; break;
            case 24: cfg.manual_set_tun = 1; break;
            case 25: cfg.mssfix = atoi(optarg); break;
            case 26: cfg.socket_buf_size = atoi(optarg); break;
            case 27: cfg.hb_mode = atoi(optarg); break;
            case 28: cfg.hb_len = atoi(optarg); break;
            case 'h': print_usage(); exit(0);
            default: print_usage(); exit(1);
        }
    }

    // Validate after every config file and CLI override has been processed.
    // This permits e.g. --config common.toml --client while still rejecting a
    // standalone config that never selects a role.
    if (cfg.is_server < 0) {
        fprintf(stderr, "Error: specify mode in TOML or use -s/-c\n");
        return -1;
    }
    if (cfg.seq_mode < 0 || cfg.seq_mode > 4) {
        fprintf(stderr, "Invalid --seq-mode: %d (expected 0..4)\n", cfg.seq_mode);
        return -1;
    }
    if (cfg.socket_buf_size <= 0 || cfg.hb_len < 0 || cfg.tun_mtu <= 0 ||
        cfg.fec_mtu <= 0 || cfg.mssfix < 0 || cfg.listen_port <= 0 ||
        cfg.listen_port > 65535 || cfg.remote_port < 0 || cfg.remote_port > 65535) {
        fprintf(stderr, "Invalid numeric configuration value\n");
        return -1;
    }
    if (cfg.log_level < 0 || cfg.log_level > 5) {
        fprintf(stderr, "Invalid --log-level: %d (expected 0..5)\n", cfg.log_level);
        return -1;
    }
    return 0;
}

static void sigpipe_cb(struct ev_loop *l, ev_signal *w, int revents) {
    mylog(log_info, "got sigpipe, ignored");
}
static void sigterm_cb(struct ev_loop *l, ev_signal *w, int revents) {
    mylog(log_info, "got sigterm, exit");
    raw_api_cleanup();
    myexit(0);
}
static void sigint_cb(struct ev_loop *l, ev_signal *w, int revents) {
    mylog(log_info, "got sigint, exit");
    raw_api_cleanup();
    myexit(0);
}

int fecraw_client_event_loop();
int fecraw_server_event_loop();

int main(int argc, char *argv[]) {
    assert(sizeof(unsigned short) == 2);
    assert(sizeof(unsigned int) == 4);
    assert(sizeof(unsigned long long) == 8);

    if (argc == 1) {
        print_usage();
        return 1;
    }

    int ret = parse_cli(argc, argv, g_cfg);
    if (ret < 0) return 1;
    if (ret == 2) {
        execlp("fecraw-tui", "fecraw-tui", NULL);
        fprintf(stderr, "fecraw-tui not found\n");
        return 1;
    }

    apply_fec_globals(g_cfg);

    raw_api_config_t rcfg;
    fill_raw_config(g_cfg, rcfg);

    // AEAD already authenticates and encrypts the entire raw payload. Keep
    // dest.cook enabled for protocol-v2 telemetry/pacing, but skip the legacy
    // inner CRC32/obscure/XOR transform.
    fecraw_disable_inner_cook = (g_cfg.cipher_mode == 4 || g_cfg.cipher_mode == 5);

    raw_api_init(&rcfg);
    atexit(raw_api_cleanup);
    raw_api_setup();

    struct ev_loop *loop = ev_default_loop(0);

    ev_signal signal_watcher_sigpipe;
    ev_signal_init(&signal_watcher_sigpipe, sigpipe_cb, SIGPIPE);
    ev_signal_start(loop, &signal_watcher_sigpipe);

    ev_signal signal_watcher_sigterm;
    ev_signal_init(&signal_watcher_sigterm, sigterm_cb, SIGTERM);
    ev_signal_start(loop, &signal_watcher_sigterm);

    ev_signal signal_watcher_sigint;
    ev_signal_init(&signal_watcher_sigint, sigint_cb, SIGINT);
    ev_signal_start(loop, &signal_watcher_sigint);

    if (geteuid() != 0) {
        mylog(log_warn, "running as non-root; raw sockets and TUN require root or CAP_NET_RAW+CAP_NET_ADMIN\n");
    }

    mylog(log_info, "fecraw starting in %s mode\n", g_cfg.is_server ? "server" : "client");
    mylog(log_info, "raw_mode=%s cipher=%s fec=%s codec=%s window=%d adaptive=%d pacing=%d small_pkt=%d\n",
          raw_api_mode_name(g_cfg.raw_mode), cipher_mode_name(g_cfg.cipher_mode),
          g_cfg.fec_str, fecraw_codec_name(g_cfg.fec_codec), g_cfg.rlnc_window,
          g_cfg.fec_adaptive, g_cfg.enable_pacing, g_cfg.small_packet_threshold);

    sub_net_uint32 = inet_addr(sub_net);

    if (strlen(tun_dev) == 0)
        sprintf(tun_dev, "fecraw%u", get_fake_random_number() % 1000);

    mylog(log_info, "using TUN interface %s\n", tun_dev);

    if (program_mode == client_mode)
        fecraw_client_event_loop();
    else
        fecraw_server_event_loop();

    return 0;
}
