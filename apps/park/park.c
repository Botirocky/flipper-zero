#include <furi.h>
#include <furi_hal.h>
#include <furi_hal_serial.h>
#include <furi_hal_serial_control.h>
#include <furi_hal_usb_cdc.h>
#include <gui/gui.h>
#include <gui/view.h>
#include <gui/view_dispatcher.h>
#include <gui/modules/submenu.h>
#include <notification/notification_messages.h>
#include <cli/cli_vcp.h>
#include <lib/subghz/receiver.h>
#include <lib/subghz/environment.h>
#include <toolbox/level_duration.h>
#include <lib/subghz/subghz_protocol_registry.h>
#include <lib/subghz/devices/devices.h>
#include <lib/subghz/devices/cc1101_int/cc1101_int_interconnect.h>
#include <lib/lfrfid/lfrfid_worker.h>
#include <lfrfid/protocols/lfrfid_protocols.h>
#include <nfc/nfc.h>
#include <nfc/nfc_poller.h>
#include <nfc/protocols/iso14443_3a/iso14443_3a_poller.h>

#include <stdio.h>
#include <string.h>

#define SOROK       5
#define SOR_HOSSZ   34
#define SOR_PUFFER  200
#define UART_BAUD   115200
#define CDC_CSATORNA 1
#define FREKVENCIA  433920000
#define VALASZ_IDO  9000
#define KULCS_IDO   10000
#define CDC_CSOMAG  64
#define TAG         "Park"

typedef enum {
    NezetMenu,
    NezetKijelzo,
} Nezet;

typedef enum {
    MenuAllapot,
    MenuMentes,
    MenuEbreszt,
    MenuNyugta,
    MenuDokk,
} MenuElem;

typedef enum {
    JelStop = (1 << 0),
    JelUart = (1 << 1),
    JelCdc = (1 << 2),
    JelKuld = (1 << 3),
    JelKulcs = (1 << 4),
    JelRadio = (1 << 5),
} Jel;

typedef enum {
    ModTavoli,
    ModDokk,
} Mod;

typedef struct {
    char cim[SOR_HOSSZ];
    char sor[SOROK][SOR_HOSSZ];
    char lab[SOR_HOSSZ];
} Kijelzo;

typedef struct {
    Gui* gui;
    ViewDispatcher* vd;
    Submenu* menu;
    View* kijelzo;
    NotificationApp* ertesites;
    FuriThread* szal;
    FuriStreamBuffer* uart_be;
    FuriStreamBuffer* radio_be;
    FuriHalSerialHandle* uart;
    CliVcp* cli_vcp;
    FuriSemaphore* cdc_kesz;
    Mod mod;
    bool dokk_indul;
    bool fut;
    char parancs[48];
    char puffer[SOR_PUFFER];
    size_t hossz;
    uint8_t uj_sor;
    uint32_t csomagok;
    uint32_t kuldve;
    bool kulcs_olvas;
    uint32_t kulcs_vege;
    SubGhzEnvironment* kornyezet;
    SubGhzReceiver* vevo;
    const SubGhzDevice* radio;
    bool radio_megy;
    ProtocolDict* rfid_szotar;
    volatile int32_t rfid_talalat;
    volatile bool nfc_kesz;
    uint8_t nfc_uid[10];
    uint8_t nfc_uid_hossz;
    bool kulcs_kell;
} Park;

static void kijelzo_rajzol(Canvas* c, void* modell) {
    Kijelzo* k = modell;
    canvas_clear(c);
    canvas_set_font(c, FontPrimary);
    canvas_draw_str(c, 0, 9, k->cim);
    canvas_draw_line(c, 0, 12, 127, 12);
    canvas_set_font(c, FontSecondary);
    for(uint8_t i = 0; i < SOROK; i++) {
        canvas_draw_str(c, 0, 23 + i * 9, k->sor[i]);
    }
    canvas_draw_line(c, 0, 54, 127, 54);
    canvas_draw_str(c, 0, 63, k->lab);
}

static void kijelzo_ir(Park* p, const char* cim, const char* lab, bool torol) {
    with_view_model(
        p->kijelzo,
        Kijelzo * k,
        {
            if(cim) strlcpy(k->cim, cim, SOR_HOSSZ);
            if(lab) strlcpy(k->lab, lab, SOR_HOSSZ);
            if(torol) memset(k->sor, 0, sizeof(k->sor));
        },
        true);
}

static void sor_ir(Park* p, uint8_t i, const char* szoveg) {
    if(i >= SOROK) return;
    with_view_model(p->kijelzo, Kijelzo * k, { strlcpy(k->sor[i], szoveg, SOR_HOSSZ); }, true);
}

static void uzenet(Park* p, const char* szoveg) {
    with_view_model(
        p->kijelzo,
        Kijelzo * k,
        {
            memset(k->sor, 0, sizeof(k->sor));
            size_t n = strlen(szoveg);
            for(uint8_t i = 0; i < SOROK && n > 0; i++) {
                size_t db = n > 25 ? 25 : n;
                memcpy(k->sor[i], szoveg, db);
                k->sor[i][db] = 0;
                szoveg += db;
                n -= db;
            }
        },
        true);
}

static void uart_be(FuriHalSerialHandle* h, FuriHalSerialRxEvent e, void* ctx) {
    Park* p = ctx;
    if(e == FuriHalSerialRxEventData) {
        uint8_t b = furi_hal_serial_async_rx(h);
        furi_stream_buffer_send(p->uart_be, &b, 1, 0);
        furi_thread_flags_set(furi_thread_get_id(p->szal), JelUart);
    }
}

static void cdc_tx(void* ctx) {
    Park* p = ctx;
    furi_semaphore_release(p->cdc_kesz);
}

static void cdc_rx(void* ctx) {
    Park* p = ctx;
    furi_thread_flags_set(furi_thread_get_id(p->szal), JelCdc);
}

static const CdcCallbacks cdc_visszahivas = {cdc_tx, cdc_rx, NULL, NULL, NULL};

static void kuld(Park* p, const char* szoveg) {
    size_t n = strlen(szoveg);
    if(p->mod == ModTavoli) {
        if(p->uart) furi_hal_serial_tx(p->uart, (const uint8_t*)szoveg, n);
        return;
    }
    while(n > 0) {
        uint16_t db = n > CDC_CSOMAG ? CDC_CSOMAG : n;
        if(furi_semaphore_acquire(p->cdc_kesz, 200) != FuriStatusOk) return;
        furi_hal_cdc_send(CDC_CSATORNA, (uint8_t*)szoveg, db);
        szoveg += db;
        n -= db;
    }
}

static void sor_feldolgoz(Park* p, char* s) {
    size_t n = strlen(s);
    while(n && (s[n - 1] == '\r' || s[n - 1] == ' ')) s[--n] = 0;
    if(n == 0) return;
    if(s[0] == 'S' && s[1] == ' ') {
        sor_ir(p, p->uj_sor++, s + 2);
    } else if(s[0] == 'K' && n == 1) {
        for(uint8_t i = p->uj_sor; i < SOROK; i++) sor_ir(p, i, "");
        p->uj_sor = 0;
        if(p->mod == ModTavoli) kijelzo_ir(p, NULL, "OK: frissites", false);
    } else if(s[0] == 'O' && n == 1) {
        p->kulcs_kell = true;
    } else if((s[0] == 'V' || s[0] == 'E') && s[1] == ' ') {
        uzenet(p, s + 2);
        notification_message(p->ertesites, s[0] == 'V' ? &sequence_success : &sequence_error);
        if(p->mod == ModTavoli) kijelzo_ir(p, NULL, "Vissza: menu", false);
    }
}

static void bajtok(Park* p, const uint8_t* b, size_t n) {
    for(size_t i = 0; i < n; i++) {
        if(b[i] == '\n') {
            p->puffer[p->hossz] = 0;
            sor_feldolgoz(p, p->puffer);
            p->hossz = 0;
        } else if(p->hossz < SOR_PUFFER - 1) {
            p->puffer[p->hossz++] = (char)b[i];
        }
    }
}

static void radio_minta(bool szint, uint32_t ido, void* ctx) {
    Park* p = ctx;
    LevelDuration ld = level_duration_make(szint, ido);
    furi_stream_buffer_send(p->radio_be, &ld, sizeof(LevelDuration), 0);
}

static void radio_dekodolt(SubGhzReceiver* r, SubGhzProtocolDecoderBase* d, void* ctx) {
    Park* p = ctx;
    FuriString* sz = furi_string_alloc();
    subghz_protocol_decoder_base_get_string(d, sz);
    subghz_receiver_reset(r);
    furi_string_replace_all(sz, "\r\n", " | ");
    furi_string_replace_all(sz, "\n", " | ");
    furi_string_replace_all(sz, "\r", "");
    FuriString* sor = furi_string_alloc_printf("R %s\n", furi_string_get_cstr(sz));
    kuld(p, furi_string_get_cstr(sor));
    p->csomagok++;
    char rovid[SOR_HOSSZ];
    snprintf(rovid, sizeof(rovid), "Radio: %.24s", furi_string_get_cstr(sz));
    sor_ir(p, SOROK - 1, rovid);
    furi_string_free(sor);
    furi_string_free(sz);
}

static void radio_indit(Park* p) {
    if(p->radio_megy) return;
    if(!p->kornyezet) {
        p->kornyezet = subghz_environment_alloc();
        subghz_environment_set_protocol_registry(p->kornyezet, (void*)&subghz_protocol_registry);
        p->vevo = subghz_receiver_alloc_init(p->kornyezet);
        subghz_receiver_set_filter(p->vevo, SubGhzProtocolFlag_Decodable);
        subghz_receiver_set_rx_callback(p->vevo, radio_dekodolt, p);
        subghz_devices_init();
        p->radio = subghz_devices_get_by_name(SUBGHZ_DEVICE_CC1101_INT_NAME);
    }
    subghz_devices_begin(p->radio);
    subghz_devices_reset(p->radio);
    subghz_devices_load_preset(p->radio, FuriHalSubGhzPresetOok650Async, NULL);
    subghz_devices_set_frequency(p->radio, FREKVENCIA);
    subghz_devices_start_async_rx(p->radio, radio_minta, p);
    p->radio_megy = true;
}

static void radio_leallit(Park* p) {
    if(!p->radio_megy) return;
    subghz_devices_stop_async_rx(p->radio);
    subghz_devices_sleep(p->radio);
    subghz_devices_end(p->radio);
    p->radio_megy = false;
}

static void radio_felszabadit(Park* p) {
    radio_leallit(p);
    if(p->kornyezet) {
        subghz_devices_deinit();
        subghz_receiver_free(p->vevo);
        subghz_environment_free(p->kornyezet);
        p->kornyezet = NULL;
    }
}

static void radio_feldolgoz(Park* p) {
    LevelDuration ld;
    while(furi_stream_buffer_receive(p->radio_be, &ld, sizeof(LevelDuration), 0) == sizeof(LevelDuration)) {
        if(level_duration_is_reset(ld)) {
            subghz_receiver_reset(p->vevo);
        } else {
            subghz_receiver_decode(p->vevo, level_duration_get_level(ld), level_duration_get_duration(ld));
        }
    }
}

static void hex(const uint8_t* b, size_t n, char* ki, size_t meret) {
    size_t j = 0;
    for(size_t i = 0; i < n && j + 3 < meret; i++) j += snprintf(ki + j, meret - j, "%02X", b[i]);
    ki[j] = 0;
}

static void rfid_kesz(LFRFIDWorkerReadResult e, ProtocolId protokoll, void* ctx) {
    Park* p = ctx;
    if(e == LFRFIDWorkerReadDone) p->rfid_talalat = protokoll;
}

static void kartya_jelent(Park* p, const char* tipus, const char* adat) {
    char sor[96];
    snprintf(sor, sizeof(sor), "C %s %s\n", tipus, adat);
    kuld(p, sor);
    char kij[SOR_HOSSZ];
    snprintf(kij, sizeof(kij), "%s %.20s", tipus, adat);
    uzenet(p, kij);
    notification_message(p->ertesites, &sequence_single_vibro);
}

static NfcCommand nfc_esemeny(NfcGenericEvent e, void* ctx) {
    Park* p = ctx;
    const Iso14443_3aPollerEvent* ev = e.event_data;
    if(e.protocol == NfcProtocolIso14443_3a && ev->type == Iso14443_3aPollerEventTypeReady) {
        const Iso14443_3aData* d = nfc_poller_get_data(e.instance);
        size_t n = 0;
        const uint8_t* uid = iso14443_3a_get_uid(d, &n);
        if(n > sizeof(p->nfc_uid)) n = sizeof(p->nfc_uid);
        memcpy(p->nfc_uid, uid, n);
        p->nfc_uid_hossz = n;
        p->nfc_kesz = true;
        return NfcCommandStop;
    }
    return NfcCommandContinue;
}

static bool rfid_kor(Park* p) {
    FURI_LOG_I(TAG, "rfid indul");
    p->rfid_talalat = -1;
    LFRFIDWorker* w = lfrfid_worker_alloc(p->rfid_szotar);
    lfrfid_worker_start_thread(w);
    lfrfid_worker_read_start(w, LFRFIDWorkerReadTypeAuto, rfid_kesz, p);
    uint32_t vege = furi_get_tick() + 2500;
    while(furi_get_tick() < vege && p->rfid_talalat < 0) furi_delay_ms(50);
    lfrfid_worker_stop(w);
    lfrfid_worker_stop_thread(w);
    lfrfid_worker_free(w);
    FURI_LOG_I(TAG, "rfid kesz %ld", (long)p->rfid_talalat);
    if(p->rfid_talalat < 0) return false;
    uint8_t adat[16] = {0};
    size_t n = protocol_dict_get_data_size(p->rfid_szotar, p->rfid_talalat);
    if(n > sizeof(adat)) n = sizeof(adat);
    protocol_dict_get_data(p->rfid_szotar, p->rfid_talalat, adat, n);
    char h[40];
    hex(adat, n, h, sizeof(h));
    kartya_jelent(p, protocol_dict_get_name(p->rfid_szotar, p->rfid_talalat), h);
    return true;
}

static bool nfc_kor(Park* p) {
    FURI_LOG_I(TAG, "nfc indul");
    p->nfc_kesz = false;
    Nfc* nfc = nfc_alloc();
    NfcPoller* poller = nfc_poller_alloc(nfc, NfcProtocolIso14443_3a);
    nfc_poller_start(poller, nfc_esemeny, p);
    uint32_t vege = furi_get_tick() + 1500;
    while(furi_get_tick() < vege && !p->nfc_kesz) furi_delay_ms(50);
    nfc_poller_stop(poller);
    nfc_poller_free(poller);
    nfc_free(nfc);
    FURI_LOG_I(TAG, "nfc kesz %d", p->nfc_kesz);
    if(!p->nfc_kesz) return false;
    char h[24];
    hex(p->nfc_uid, p->nfc_uid_hossz, h, sizeof(h));
    kartya_jelent(p, "NFC-A", h);
    return true;
}

static void kulcs_olvasas(Park* p) {
    radio_leallit(p);
    uzenet(p, "Erintsd a kartyat vagy   kulcstartot a Flipper   hatuljahoz...");
    kijelzo_ir(p, NULL, "Olvasas, 10 mp", false);
    if(!p->rfid_szotar) p->rfid_szotar = protocol_dict_alloc(lfrfid_protocols, LFRFIDProtocolMax);
    uint32_t vege = furi_get_tick() + KULCS_IDO;
    bool talalt = false;
    while(!talalt && furi_get_tick() < vege && p->fut) talalt = rfid_kor(p) || nfc_kor(p);
    if(!talalt) {
        uzenet(p, "Nem volt kartya. OK: ujra");
        kuld(p, "N\n");
    }
    kijelzo_ir(p, NULL, "OK: kulcs  Vissza: ki", false);
    radio_indit(p);
}

static void dokk_be(Park* p) {
    p->cli_vcp = furi_record_open(RECORD_CLI_VCP);
    furi_hal_usb_unlock();
    furi_check(furi_hal_usb_set_config(&usb_cdc_dual, NULL) == true);
    cli_vcp_enable(p->cli_vcp);
    furi_hal_cdc_set_callbacks(CDC_CSATORNA, (CdcCallbacks*)&cdc_visszahivas, p);
    kijelzo_ir(p, "Park - dokk", "OK: kulcs  Vissza: ki", true);
    uzenet(p, "Varakozas a Pi-re...");
    radio_indit(p);
}

static void dokk_ki(Park* p) {
    radio_felszabadit(p);
    if(p->rfid_szotar) {
        protocol_dict_free(p->rfid_szotar);
        p->rfid_szotar = NULL;
    }
    furi_hal_cdc_set_callbacks(CDC_CSATORNA, NULL, NULL);
    cli_vcp_disable(p->cli_vcp);
    furi_hal_usb_unlock();
    furi_check(furi_hal_usb_set_config(&usb_cdc_single, NULL) == true);
    cli_vcp_enable(p->cli_vcp);
    furi_record_close(RECORD_CLI_VCP);
}

static void tavoli_be(Park* p) {
    p->uart = furi_hal_serial_control_acquire(FuriHalSerialIdUsart);
    if(!p->uart) return;
    furi_hal_serial_init(p->uart, UART_BAUD);
    furi_hal_serial_async_rx_start(p->uart, uart_be, p, false);
}

static void tavoli_ki(Park* p) {
    if(!p->uart) return;
    furi_hal_serial_async_rx_stop(p->uart);
    furi_hal_serial_deinit(p->uart);
    furi_hal_serial_control_release(p->uart);
    p->uart = NULL;
}

static int32_t munkas(void* ctx) {
    Park* p = ctx;
    if(p->mod == ModDokk) dokk_be(p);
    else tavoli_be(p);
    uint32_t hello = 0, kerdes = 0;
    while(true) {
        uint32_t j = furi_thread_flags_wait(JelStop | JelUart | JelCdc | JelKuld | JelKulcs, FuriFlagWaitAny, 20);
        if(!(j & FuriFlagError) && (j & JelStop)) break;
        if(p->mod == ModDokk) {
            uint8_t b[CDC_CSOMAG];
            int32_t n;
            while((n = furi_hal_cdc_receive(CDC_CSATORNA, b, sizeof(b))) > 0) bajtok(p, b, n);
            radio_feldolgoz(p);
            if((!(j & FuriFlagError) && (j & JelKulcs)) || p->kulcs_kell) {
                p->kulcs_kell = false;
                kulcs_olvasas(p);
            }
            if(furi_get_tick() - hello > 5000) {
                hello = furi_get_tick();
                char s[48];
                snprintf(s, sizeof(s), "H dokk %lu\n", (unsigned long)p->csomagok);
                kuld(p, s);
            }
        } else {
            uint8_t b[64];
            size_t n;
            while((n = furi_stream_buffer_receive(p->uart_be, b, sizeof(b), 0)) > 0) {
                bajtok(p, b, n);
                kerdes = 0;
            }
            if(!(j & FuriFlagError) && (j & JelKuld)) {
                if(!p->uart) {
                    uzenet(p, "A soros port foglalt.");
                } else {
                    p->uj_sor = 0;
                    p->hossz = 0;
                    kuld(p, p->parancs);
                    kerdes = furi_get_tick();
                }
            }
            if(kerdes && furi_get_tick() - kerdes > VALASZ_IDO) {
                kerdes = 0;
                uzenet(p, "Nincs valasz a wifi-     modultol. Be van dugva, es a Park firmware fut?");
                kijelzo_ir(p, NULL, "OK: ujra", false);
                notification_message(p->ertesites, &sequence_error);
            }
        }
    }
    if(p->mod == ModDokk) dokk_ki(p);
    else tavoli_ki(p);
    return 0;
}

static void munkas_indit(Park* p, Mod mod) {
    if(p->szal) {
        if(p->mod == mod) return;
        furi_thread_flags_set(furi_thread_get_id(p->szal), JelStop);
        furi_thread_join(p->szal);
        furi_thread_free(p->szal);
        p->szal = NULL;
    }
    p->mod = mod;
    p->szal = furi_thread_alloc_ex("ParkMunkas", 4096, munkas, p);
    furi_thread_start(p->szal);
}

static void munkas_leallit(Park* p) {
    if(!p->szal) return;
    furi_thread_flags_set(furi_thread_get_id(p->szal), JelStop);
    furi_thread_join(p->szal);
    furi_thread_free(p->szal);
    p->szal = NULL;
}

static void tavoli_kuld(Park* p, const char* cim, const char* parancs) {
    munkas_indit(p, ModTavoli);
    strlcpy(p->parancs, parancs, sizeof(p->parancs));
    kijelzo_ir(p, cim, "Varakozas...", true);
    uzenet(p, "Kapcsolodas a Pi-hez a  wifi-modulon at...");
    view_dispatcher_switch_to_view(p->vd, NezetKijelzo);
    furi_thread_flags_set(furi_thread_get_id(p->szal), JelKuld);
}

static void menu_valaszt(void* ctx, uint32_t i) {
    Park* p = ctx;
    switch(i) {
    case MenuAllapot:
        tavoli_kuld(p, "Park - allapot", "ALLAPOT\n");
        break;
    case MenuMentes:
        tavoli_kuld(p, "Mentes most", "DO mentes\n");
        break;
    case MenuEbreszt:
        tavoli_kuld(p, "Nagy gep ebresztese", "DO ebreszt\n");
        break;
    case MenuNyugta:
        tavoli_kuld(p, "Or nyugtazasa", "DO nyugta\n");
        break;
    case MenuDokk:
        munkas_indit(p, ModDokk);
        view_dispatcher_switch_to_view(p->vd, NezetKijelzo);
        break;
    }
}

static bool kijelzo_gomb(InputEvent* e, void* ctx) {
    Park* p = ctx;
    if(e->type != InputTypeShort || e->key != InputKeyOk || !p->szal) return false;
    if(p->mod == ModDokk) {
        furi_thread_flags_set(furi_thread_get_id(p->szal), JelKulcs);
    } else if(p->parancs[0] == 'A') {
        kijelzo_ir(p, NULL, "Frissites...", false);
        furi_thread_flags_set(furi_thread_get_id(p->szal), JelKuld);
    }
    return true;
}

static uint32_t vissza_menube(void* ctx) {
    Park* p = ctx;
    if(p->mod == ModDokk) munkas_leallit(p);
    return NezetMenu;
}

static uint32_t kilep(void* ctx) {
    UNUSED(ctx);
    return VIEW_NONE;
}

static bool vissza_esemeny(void* ctx) {
    UNUSED(ctx);
    return false;
}

int32_t park_app(void* arg) {
    Park* p = malloc(sizeof(Park));
    memset(p, 0, sizeof(Park));
    p->fut = true;
    p->dokk_indul = arg && strcmp((const char*)arg, "dokk") == 0;
    p->uart_be = furi_stream_buffer_alloc(512, 1);
    p->radio_be = furi_stream_buffer_alloc(sizeof(LevelDuration) * 1024, sizeof(LevelDuration));
    p->cdc_kesz = furi_semaphore_alloc(1, 1);
    p->gui = furi_record_open(RECORD_GUI);
    p->ertesites = furi_record_open(RECORD_NOTIFICATION);

    p->vd = view_dispatcher_alloc();
    view_dispatcher_set_event_callback_context(p->vd, p);
    view_dispatcher_set_navigation_event_callback(p->vd, vissza_esemeny);

    p->menu = submenu_alloc();
    submenu_set_header(p->menu, "Botirocky szerverpark");
    submenu_add_item(p->menu, "Allapot", MenuAllapot, menu_valaszt, p);
    submenu_add_item(p->menu, "Mentes most", MenuMentes, menu_valaszt, p);
    submenu_add_item(p->menu, "Nagy gep ebresztese", MenuEbreszt, menu_valaszt, p);
    submenu_add_item(p->menu, "Or nyugtazasa", MenuNyugta, menu_valaszt, p);
    submenu_add_item(p->menu, "Dokk mod (Pi USB)", MenuDokk, menu_valaszt, p);
    view_set_previous_callback(submenu_get_view(p->menu), kilep);
    view_dispatcher_add_view(p->vd, NezetMenu, submenu_get_view(p->menu));

    p->kijelzo = view_alloc();
    view_allocate_model(p->kijelzo, ViewModelTypeLocking, sizeof(Kijelzo));
    view_set_context(p->kijelzo, p);
    view_set_draw_callback(p->kijelzo, kijelzo_rajzol);
    view_set_input_callback(p->kijelzo, kijelzo_gomb);
    view_set_previous_callback(p->kijelzo, p->dokk_indul ? kilep : vissza_menube);
    view_dispatcher_add_view(p->vd, NezetKijelzo, p->kijelzo);

    view_dispatcher_attach_to_gui(p->vd, p->gui, ViewDispatcherTypeFullscreen);
    if(p->dokk_indul) {
        munkas_indit(p, ModDokk);
        view_dispatcher_switch_to_view(p->vd, NezetKijelzo);
    } else {
        view_dispatcher_switch_to_view(p->vd, NezetMenu);
    }
    view_dispatcher_run(p->vd);

    p->fut = false;
    munkas_leallit(p);
    view_dispatcher_remove_view(p->vd, NezetMenu);
    view_dispatcher_remove_view(p->vd, NezetKijelzo);
    submenu_free(p->menu);
    view_free(p->kijelzo);
    view_dispatcher_free(p->vd);
    furi_record_close(RECORD_NOTIFICATION);
    furi_record_close(RECORD_GUI);
    furi_semaphore_free(p->cdc_kesz);
    furi_stream_buffer_free(p->radio_be);
    furi_stream_buffer_free(p->uart_be);
    free(p);
    return 0;
}
