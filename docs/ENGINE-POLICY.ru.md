# Engine selection for new images

FLR 0.9 resolves upstream versions for each image build.

- **OpenWrt** follows the official stable release for the Flint 2 target.
  The build resolves the matching SDK and ImageBuilder by digest and verifies
  the target profile, kernel ABI and feed commits.
- **Go** follows the current stable compiler. `go.mod` sets the controller's
  minimum version and records its module dependencies.
- **sing-box** follows the official stable source release. The build compares
  the archive with its Git tree, applies the FLR patch at verified anchors,
  runs the patch tests, and checks production-generated configurations with
  the matching AMD64 build. The image uses the matching static ARM64 build.
- **Xray, wstunnel, zapret2 and AmneziaWG** select the newest eligible release
  that passes their existing checks. AmneziaWG matches module and tools UAPI
  and accepts numeric module tag revisions.

The source lock contains historical build inputs and package layout
contracts. Each run records the selected release tags, exact source commits
and artifact hashes. Release candidates, preview builds and mutable download
references are excluded. API, digest and unclassified build failures stop
the release. A recognized native compatibility rejection can advance to an
older upstream candidate for the prebuilt engines. The patched sing-box
source build and OpenWrt use the current stable release and fail the run if
it cannot be validated.

For Xray, the source check recognizes the older combined transport schema and
the current layout with separate method, security and socket option files.
Both layouts must pass the same field, WebSocket and native config checks.

[Updates between images](ENGINE-UPDATES.md)

## Compatibility checks

В существующем Linux CI production importer/renderers создают синтетические
конфиги HY2 Gecko/Salamander, TLS/Reality и транспортов, XHTTP modes, SS2022 с
ShadowTLS и WGWS wrapper/compact URI. Точные конфиги проверяют
matching-version AMD64 движки: `sing-box check`, `xray run -test`, парсер owned
wstunnel CLI и `nfqws2 --dry-run` с фиксированными Lua/параметрами. Xray дополнительно
проверяется по полям matching-version официальной transport schema, поскольку
его JSON loader способен игнорировать неизвестные поля. AWG проходит проверку
официальных Git blobs, полного набора требуемых 3.1 UAPI индексов и их совпадения
между module/tools; разрешение на выпуск даёт только последующая успешная
SDK-сборка и проверка module ABI/netifd в rootfs.

Нативный Xray REALITY допускает только RAW/tcp, XHTTP/splithttp и gRPC.
REALITY+WS и другие неподдерживаемые сочетания явно отклоняются при импорте;
TLS+WS остаётся поддерживаемым, включая early data. Это ограничение не
переносится на отдельный backend sing-box без доказательства.

Xray WS `maxEarlyData` переводится в нативный `ed` query пути. Допустимы
отсутствующий `earlyDataHeaderName` или стандартный `Sec-WebSocket-Protocol`
без учёта регистра; другие заголовки явно отклоняются при импорте, поскольку
нативный Xray их не реализует. Custom early-data headers sing-box сохраняются.
Значение должно быть целым 0…2147483647; ноль не добавляет новый query.
Дублирующийся, неверный или конфликтующий `ed`, изменение прочих path/query
байтов при нативной нормализации и конфликт со статическим
`Sec-WebSocket-Protocol` отклоняются. Схема всех семи gRPC полей и matching-source
WS Build/dialer проверяются вместе с nondefault production-rendered fixtures.

Fallback разрешён только при установленном отсутствии поддерживаемой схемы,
ABI/CLI возможности или распознанном отказе парсера. Сигнал, crash, timeout и
неизвестный nonzero native status завершают сборку ошибкой. Для Xray/nfqws2
неизвестные сообщения об ошибке не угадываются как несовместимость.

Отдельные официальные ARM64 archives и SHA256 определяют байты пакетов.
SDK и inspector сравнивают ARM64 бинарники, Lua и лицензии с payloads,
проверенными resolver; AMD64 программы в образ не включаются. Выдача содержит
resolved `versions.lock.json`, исходный `source-versions.lock.json`, SDK feed
provenance, SDK report, build-info и итоговые SHA256SUMS. При сбоях CI сохраняет
ограниченный вывод и полный SDK/ImageBuilder log без приватного signing payload.

Это проверка схемы, парсера и состава образа, а не проверка работы соединений
с сервером. Она не доказывает boot, recovery, реальное прохождение трафика,
работу всех комбинаций пользовательских параметров или результат обхода ISP.
Флаги hardware/end-to-end/ISP остаются false; VPN и direct bypass выключены
по умолчанию. Постоянный direct SOCKS 1080 и временный 1088 остаются отдельными
контрактами контроллера и проверяются его существующей Go suite.
