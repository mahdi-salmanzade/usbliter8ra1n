# usbliter8 A13 Jailbreak Research — Статус

**Дата:** 2026-06-20 | **Устройство:** iPhone 11 (A13, T8030, BDID:04)
**RP2350:** заказан, ожидаем доставку

---

## Что сделано

### Инструменты (готовы к использованию)

| Файл | Что делает |
|------|-----------|
| `usbliter8ctl` | 10 команд: serial, info, test, demote, boot, **read, write, dump**, kbag, pongo |
| `tools/orchestrator.py` | Monitor RP2350 serial → detect PWND → load payload → PongoOS shell |
| `tools/iboot_patcher.py` | Патчит iBoot: image4 bypass + boot-args + **CTRR lockdown NOP** |
| `tools/kernel_patcher.py` | Framework для arm64e kernelcache (strings найдены, ADRP xref через IDA) |
| `tools/dfu_probe.py` | USB DFU research probe (протестировано на живом iPhone 11 в DFU) |
| `usb_req_handler/handler.c` | Расширенный: READ/WRITE/TEST/AES_GID команды |

### Firmware (дешифровано и пропатчено)

**iOS 17.0 (21A329) — target для jailbreak:**

| Файл | Статус |
|------|--------|
| `firmware/iPhone12,1_17.0/iboot_patched.raw` | ✅ 6 патчей (image4 + CTRR NOP) |
| `firmware/iPhone12,1_17.0/ibss_patched.raw` | ✅ 5 патчей (image4 + CTRR NOP) |
| `firmware/iPhone12,1_17.0/kernelcache.raw` | ✅ 52.7 MB, MH_FILESET arm64e |
| `firmware/iPhone12,1_17.0/devicetree.raw` | ✅ извлечён |
| iBoot version: **iBoot-10151.2.12** | |

**iOS 27.0 beta (24A5355q) — для research:**

| Файл | Статус |
|------|--------|
| `firmware/iPhone12,1_27.0/iboot_patched.raw` | ✅ 14 патчей |
| `firmware/iPhone12,1_27.0/kernelcache.raw` | ✅ 64.3 MB, в IDA с именованными функциями |

### IDA Analysis (kernelcache iOS 27.0)

| Функция | Адрес | Callers | Патч |
|---------|-------|---------|------|
| `PE_i_can_has_debugger` | `0xFFFFFFF00A97C108` | 205 | MOV W0, #1; RET |
| `AMFI_cs_enforcement` | `0xFFFFFFF008EFBC20` | 2 | NOP check |
| `sandbox_check_handler` | `0xFFFFFFF009EE3E94` | 1 | Stub ops |
| `bsd_init` | `0xFFFFFFF00A632954` | 1 | NOP rootvp panic |
| debug-enabled global | `0xFFFFFFF007C70110` | 46 refs | — |

### CTRR lockdown адреса (iBoot)

| iOS | CTRR_CTL NOP | CTRR_LOCK NOP |
|-----|-------------|---------------|
| 17.0 | `0x870032FA4`, `0x870032FB4` | `0x870032FC0` |
| 27.0 | `0x87002E904`, `0x87002E924` | `0x87002E910` |

### Research Reports

| Файл | Содержание |
|------|-----------|
| `usbliter8_palera1n_research.md` | Главный отчёт (45 agents) |
| `ADAPTATION_PLAN.md` | План адаптации vphone-cli → A13 |
| `TOOLING_READINESS.md` | Матрица готовности инструментов |
| `ANALYSIS.md` | Firmware analysis с оффсетами |

---

## Ключевые факты (из Discord / Apple Wiki)

- **RP2350 обязателен** — Mac USB не может послать <8 byte SETUP пакеты
- **zip/@zippgod24 = тролль** — "Mac-only" скриншоты были фейком
- **SEP можно не грузить** (Siguza) — потеряется Face ID/Keychain, но устройство работает
- **iOS 17+ /var зашифрован SEP** — полный JB только на iOS 15-16, на 17+ только research ramdisk
- **AES seed bits** — Siguza: SEP может отключить GID key до DFU, нужна проверка на железе
- **Spironolactone** (Orangera1n) — уже грузит полный boot chain на A13, код пока приватный
- **Nick Chan редактирует usbliter8 на Apple Wiki** — palera1n команда в теме
- **checkm8 UAF не запатчен на A12/A13** — но heap leak отсутствует
- **usbliter8 начинается ровно где кончается checkm8** (ROM 3865→4479)

---

## Когда приедет RP2350

```bash
# 1. Прошить UF2 (скачать из GitHub Releases)
#    Зажать BOOTSEL → подключить к Mac → перетащить .uf2

# 2. Подключить iPhone 11 в DFU к RP2350
./tools/orchestrator.py monitor

# 3. После "exploit SUCCESS!" — переключить кабель на Mac
./usbliter8ctl test           # проверить handler
./usbliter8ctl serial         # показать PWND
./usbliter8ctl dump securerom # дамп SecureROM (192KB) для анализа

# 4. Загрузить патченный iBoot
./usbliter8ctl boot firmware/iPhone12,1_17.0/ibss_patched.raw

# 5. TODO: загрузить iBEC, kernel, ramdisk через DFU protocol
```

---

## Что осталось

| Задача | Блокер |
|--------|--------|
| Boot-args redirect на iOS 17.0 | ADRP pattern отличается, нужен IDA |
| Kernel patcher ADRP xref resolution | Нужна VA→fileoff трансляция для MH_FILESET |
| SSH ramdisk для A13 | Нужен vphone-cli ramdisk_build.py порт |
| AES/GID key test | Нужна плата + проверка seed bits |
| End-to-end boot chain | Нужна плата для тестирования |
