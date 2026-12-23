"use strict";

// Состояние подключения и выбор пользователя показываем отдельно.
function protectionSummary(status, settings) {
  const android = status?.platform === "android";
  const live = status?.running && !status.paused && !status.busy;
  const split = settings?.split ?? {};
  const include = split.app_mode === "include" && split.apps_include?.length;
  const exclude = split.app_mode === "exclude" && split.apps_exclude?.length;
  const rules = split.site_routes?.length || split.app_routes?.length ||
    split.direct_domains?.length || split.proxy_domains?.length || (split.ru_direct && !status?.domestic);
  const proxy = !android && status?.mode === "proxy";
  const scope = include ? "Выбранные приложения" : exclude ? "Есть исключения для приложений"
    : rules ? "По правилам маршрутизации" : "VPN по умолчанию";
  const traffic = proxy ? `Системный прокси 127.0.0.1:${status.mixed_port} · без пароля`
    : `${android ? "Android VPN" : "TUN"} · ${scope}`;
  const baseDns = !live ? (status?.busy ? "Проверяем настройки…" : "VPN не активен")
    : proxy ? "Только для трафика через прокси. Другие запросы обрабатывает система."
    : include ? (android
      ? "Для выбранных приложений по правилам VPN. Остальные запросы по умолчанию идут напрямую."
      : "Для выбранных приложений и системного DNS — через VPN. Российские сайты и прямые запросы остальных программ идут напрямую.")
    : exclude || rules ? "По правилам VPN. Для исключений и служебных запросов возможен прямой DNS."
    : "Через VPN по умолчанию. Служебные запросы могут идти напрямую.";
  const dns = live && settings?.block_ads ? `${baseDns} Блокировка рекламы: AdGuard DNS.` : baseDns;

  let warning = false;
  let firewall = "";
  let message = "";
  if (!android && status) {
    const state = status.kill_switch_status;
    firewall = {
      off: status.kill_switch_requested ? "Включится при подключении" : "Выключен",
      active: "Брандмауэр включён, исходящие соединения по умолчанию блокируются",
      partial: "Часть профилей брандмауэра не защищена. Проверьте настройки Windows.",
      failed: "Защита не действует. Проверьте брандмауэр Windows и подключитесь заново.",
      unverified: "Не удалось подтвердить защиту. Проверьте брандмауэр Windows.",
    }[state] ?? "Состояние неизвестно";
    if (status.busy && state === "unverified") firewall = "Проверяем брандмауэр…";
    warning = state !== "off" && state !== "active";
    if (status.kill_switch_can_restore && !status.kill_switch_requested) {
      warning = true;
      firewall = "Сохранена предыдущая политика. Отключитесь и восстановите настройки брандмауэра.";
    }
    if (warning) message = "Kill switch · " + firewall;
  }
  let sharing = "";
  if (android) {
    sharing = live && status.sharing_port ? `Раздача без пароля · порт ${status.sharing_port}`
      : live && settings?.allow_lan ? "Раздача не активна. Для новой сети выключите и снова включите раздачу."
      : "Раздача не активна";
    if (live && (status.sharing_port || settings?.allow_lan)) message = sharing;
  }
  return { traffic, dns, firewall, warning, message, sharing };
}
