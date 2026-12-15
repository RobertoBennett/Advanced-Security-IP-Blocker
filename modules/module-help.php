<?php
/**
 * ASB Module: Вкладка «Помощь» (Справочник по всем категориям плагина).
 *
 * Автоматически подключается ядром из modules/module-*.php.
 * Содержит структурированную документацию по всем вкладкам, модулям,
 * WAF-правилам, REST API, WP-CLI и рекомендациям по SEO / защите от noindex.
 */

defined('ABSPATH') || exit;

class ASB_Module_Help {

    public function __construct() {
        add_action('admin_enqueue_scripts', [$this, 'enqueue_admin_scripts']);
        add_action('asb_render_tab_buttons',  [$this, 'render_tab_button'], 90);
        add_action('asb_render_tab_contents', [$this, 'render_tab_content'], 90, 1);
    }

    public function enqueue_admin_scripts($hook) {
        if ($hook !== 'settings_page_advanced-security-blocker') {
            return;
        }
        $ver = defined('ASB_BLOCKER_VERSION') ? ASB_BLOCKER_VERSION : '2.4.1';
        wp_enqueue_script(
            'asb-module-help-js',
            ASB_PLUGIN_URL . 'js/asb-module-help.js',
            ['jquery', 'asb-admin-js'],
            $ver,
            true
        );
    }

    public function render_tab_button() {
        echo '<button type="button" class="asb-tab-btn" data-tab="tab-help"><span class="dashicons dashicons-editor-help"></span> Помощь</button>';
    }

    /**
     * Полный каталог справочных разделов для всех категорий плагина.
     *
     * @return array<int, array<string, mixed>>
     */
    public static function get_help_categories() {
        return [
            [
                'id'      => 'help-ip-blocking',
                'tab'     => 'tab-ip-blocking',
                'icon'    => 'dashicons-lock',
                'title'   => '1. Блокировка IP (.htaccess)',
                'summary' => 'Ручная блокировка IPv4, IPv6, CIDR-подсетей и автономных систем ASN на уровне веб-сервера Apache.',
                'items'   => [
                    'Форматы записей: одиночные IP (192.168.0.1, 2001:db8::1), подсети CIDR (192.168.1.0/24), номера ASN (AS15169). Каждая запись с новой строки.',
                    'Перед любой записью в .htaccess плагин создаёт резервную копию (хранится до 10 последних бэкапов в wp-content/security-blocker-backups/).',
                    'Дубликаты и пустые строки удаляются автоматически. При ошибке записи срабатывает автоматический откат к резервной копии.',
                    'Все правила изолированы маркером # IP_BLOCKER_SAFE_MARKER и не затрагивают стандартные правила WordPress.',
                ],
                'tip'     => 'Если вы используете Nginx без Apache, дополнительно генерируйте файл wp-content/asb_nginx.conf во вкладке «Статус» и подключайте его через include в конфиге Nginx.',
            ],
            [
                'id'      => 'help-login-protection',
                'tab'     => 'tab-login-protection',
                'icon'    => 'dashicons-admin-network',
                'title'   => '2. Вход / XML-RPC',
                'summary' => 'Жёсткое ограничение доступа к wp-login.php и xmlrpc.php по белому списку IP / CIDR / ASN в .htaccess.',
                'items'   => [
                    'Включите защиту wp-login.php, чтобы страницу авторизации могли открывать только указанные вами IP-адреса.',
                    'Включите защиту xmlrpc.php, чтобы полностью перекрыть атаки усиленного перебора паролей (system.multicall) и DDoS через pingback.',
                    'Перед сохранением обязательно добавьте свой текущий IP (отображается в шапке панели) в список разрешённых.',
                ],
                'tip'     => 'Если у вас динамический домашний IP, вместо одного адреса укажите подсеть провайдера (/24) или номер его ASN, либо используйте защиту брутфорса и WAF.',
            ],
            [
                'id'      => 'help-file-protection',
                'tab'     => 'tab-file-protection',
                'icon'    => 'dashicons-media-code',
                'title'   => '3. Защита опасных файлов',
                'summary' => 'Запрет прямого скачивания резервных копий, логов, дампов БД и служебных файлов через <FilesMatch>.',
                'items'   => [
                    'Указывайте имена файлов и маски с символом * по одной на строку: например, *.log, *.bak, *.sql, *.ini, wp-config.php, readme.html, error_log.',
                    'Плагин экранирует имена и формирует единый блок # DANGEROUS_FILES_MARKER в .htaccess.',
                    'Запросы к защищённым файлам отбиваются веб-сервером с кодом 403 до запуска PHP и WordPress.',
                ],
                'tip'     => 'Не добавляйте в список общие расширения сайта (*.php, *.js, *.css, *.jpg), иначе перестанут открываться страницы и ресурсы темы.',
            ],
            [
                'id'      => 'help-bot-protection',
                'tab'     => 'tab-bot-protection',
                'icon'    => 'dashicons-filter',
                'title'   => '4. Боты (фильтрация по User-Agent)',
                'summary' => 'Блокировка нежелательных парсеров, SEO-краулеров и сканеров по строке User-Agent в .htaccess.',
                'items'   => [
                    'Указывайте фрагменты User-Agent через вертикальную черту |, например: MJ12bot|AhrefsBot|SemrushBot|DotBot|Scrapy.',
                    'Плагин автоматически очищает опасные спецсимволы, разбивает список на группы по 100 записей и создаёт правила SetEnvIfNoCase + Deny from env=block_bot.',
                    'Фильтрация срабатывает для методов GET, POST и HEAD.',
                ],
                'tip'     => 'Никогда не добавляйте слишком короткие общие фрагменты вроде Bot, Crawler, Mozilla или Google — это заблокирует поисковых роботов Google и Яндекс.',
            ],
            [
                'id'      => 'help-brute-force',
                'tab'     => 'tab-brute-force',
                'icon'    => 'dashicons-warning',
                'title'   => '5. Брутфорс-защита и гео-блокировка',
                'summary' => 'Автоматический бан за неудачные попытки входа, репутационная проверка IP, Fail2Ban, Nginx Rate-Limit и гео-фильтр.',
                'items'   => [
                    'Макс. попыток / Окно времени / Длительность блокировки: например, 5 ошибок за 15 минут → бан на 60 минут (0 = постоянный бан).',
                    '«Блокировать по всему сайту»: при включении заблокированный IP не может открыть ни админку, ни публичные страницы. При отключении блокируются только wp-login.php, xmlrpc.php и /wp-admin/.',
                    '«Автодобавление в .htaccess»: переносит нарушителей на уровень Apache для снятия нагрузки с PHP.',
                    'Гео-блокировка: двухбуквенные коды ISO стран через запятую (например, CN,KP). Определение страны кешируется через ip-api.com.',
                    'IPQualityScore / Fail2Ban / Nginx Rate Limit: опциональная проверка репутации после 2-й ошибки, запись событий в error_log и генерация лимитов 30r/s.',
                ],
                'tip'     => 'Всегда держите включённым Белый список для своих IP, а при гео-блокировке убедитесь, что не блокируете страны дата-центров Google/Яндекс (например, US/RU), если сайт продвигается там.',
            ],
            [
                'id'      => 'help-myipms',
                'tab'     => 'tab-myipms',
                'icon'    => 'dashicons-cloud',
                'title'   => '6. Внешние списки IP (12 баз угроз)',
                'summary' => 'Автоматическое обновление списков известных ботнетов, спам-сетей, Tor-выходов и сканеров по WP-Cron.',
                'items'   => [
                    'Доступны 12 источников (Myip.ms, FireHOL Level 1/2/3, Spamhaus DROP, Emerging Threats, CINS Army, Blocklist.de, Greensnow, Tor Exit Nodes и др.).',
                    'Режим «.htaccess»: записывает правила в блок # MYIPMS_BLACKLIST_MARKER. Подходит для небольших списков.',
                    'Режим «WP Blocking (O(log N))»: сохраняет отсортированные файлы в wp-content/ и проверяет IP бинарным поиском за микросекунды без раздувания .htaccess — рекомендуется при выборе нескольких крупных баз.',
                    'IP из вашего Белого списка автоматически исключаются при сборке внешних баз.',
                ],
                'tip'     => 'Если после включения крупных списков (например, FireHOL Level 3) вы заметили ложные срабатывания для обычных посетителей или ботов, оставьте только Spamhaus DROP, Blocklist.de и Myip.ms.',
            ],
            [
                'id'      => 'help-manage-blocks',
                'tab'     => 'tab-manage-blocks',
                'icon'    => 'dashicons-list-view',
                'title'   => '7. База блокировок и экспорт',
                'summary' => 'Единый реестр временных, постоянных (WP) и .htaccess блокировок, массовые операции и экспорт правил.',
                'items'   => [
                    'Отображает все активные блокировки с поиском, пагинацией и фильтром количества строк на странице.',
                    'Позволяет вручную заблокировать IP/CIDR/ASN (только на уровне WP без правки .htaccess) или массово разблокировать отмеченные записи.',
                    'Кнопка экспорта выгружает список в форматах TXT, CSV, JSON, Apache (.htaccess) и Nginx (deny ...;).',
                    'Ниже таблицы хранится журнал разблокировок (кто, когда и по какой причине снял блокировку).',
                ],
                'tip'     => 'При снятии блокировки запись удаляется одновременно из БД, опции asb_wp_blocked_ips, .htaccess, Redis и Cloudflare.',
            ],
            [
                'id'      => 'help-whitelist',
                'tab'     => 'tab-whitelist',
                'icon'    => 'dashicons-yes-alt',
                'title'   => '8. Белый список',
                'summary' => 'Доверенные IP, подсети CIDR и ASN, имеющие абсолютный иммунитет ко всем блокировкам плагина и WAF.',
                'items'   => [
                    'Поддерживаются одиночные IPv4/IPv6, диапазоны CIDR и номера ASN.',
                    'Проверка белого списка выполняется раньше брутфорса, внешних списков, гео-блокировки и правил WAF.',
                    'Быстрое добавление и удаление работает по AJAX без перезагрузки страницы.',
                ],
                'tip'     => 'Добавьте сюда IP вашего офиса, сервера мониторинга, платёжных вебхуков и доверенных API-клиентов.',
            ],
            [
                'id'      => 'help-analytics',
                'tab'     => 'tab-analytics',
                'icon'    => 'dashicons-chart-area',
                'title'   => '9. Аналитика атак',
                'summary' => 'Интерактивные графики Chart.js за последние 30 дней и распределение инцидентов по категориям.',
                'items'   => [
                    'Линейный график показывает динамику атак по дням, кольцевая диаграмма — доли типов угроз (брутфорс, внешние списки, гео-блок, плохая репутация и др.).',
                    'Журнал автоматически ограничен последними 5 000 записями для экономии памяти и размера базы данных.',
                    'Отдельная страница «Аналитика атак» также доступна в меню «Настройки → Аналитика атак».',
                ],
                'tip'     => 'Графики подгружаются лениво при первом открытии вкладки, чтобы не замедлять остальную работу админ-панели.',
            ],
            [
                'id'      => 'help-cloudflare',
                'tab'     => 'tab-cloudflare',
                'icon'    => 'dashicons-admin-site-alt3',
                'title'   => '10. Cloudflare Firewall',
                'summary' => 'Автоматическая синхронизация заблокированных и разблокированных IP с Cloudflare Access Rules.',
                'items'   => [
                    'Заполните Cloudflare Email, Global API Key и Zone ID (берётся на главной странице домена в панели Cloudflare).',
                    'При любой ручной или автоматической блокировке плагин отправляет правило block на периметр Cloudflare.',
                    'При разблокировке правило автоматически удаляется из Cloudflare.',
                ],
                'tip'     => 'Убедитесь, что Cloudflare передаёт реальный IP посетителя в заголовке CF-Connecting-IP — плагин распознаёт его автоматически.',
            ],
            [
                'id'      => 'help-telegram',
                'tab'     => 'tab-telegram',
                'icon'    => 'dashicons-format-chat',
                'title'   => '11. Telegram-уведомления',
                'summary' => 'Мгновенные оповещения о блокировках и ежедневные сводки безопасности в Telegram.',
                'items'   => [
                    'Создайте бота через @BotFather и скопируйте Bot Token.',
                    'Узнайте свой Chat ID (через @userinfobot или ID группы/канала, куда добавлен бот) и нажмите «Отправить тест».',
                    'Можно независимо включать мгновенные алерты и ежедневный отчёт в заданное время (по WP-Cron).',
                ],
                'tip'     => 'При экспорте настроек в JSON токен Telegram и ключи Cloudflare по умолчанию НЕ включаются в файл для вашей безопасности.',
            ],
            [
                'id'      => 'help-email-blocker',
                'tab'     => 'tab-email-blocker',
                'icon'    => 'dashicons-email-alt',
                'title'   => '12. Модуль Email Blocker',
                'summary' => 'Защита форм регистрации, комментариев, WooCommerce и CF7 от спам-адресов и одноразовых почт.',
                'items'   => [
                    'Чёрный и белый списки поддерживают точные email, домены (@spam.com, spam.com) и маски (*.xyz).',
                    'Подключаются до 5 внешних баз одноразовых почтовых доменов с обновлением по CRON.',
                    'Дополнительные проверки: наличие MX-записи у домена, репутация email в StopForumSpam и Live AJAX-проверка прямо при вводе на фронтенде.',
                    'Встроенный калькулятор позволяет мгновенно протестировать любой email до сохранения.',
                ],
                'tip'     => 'Режим «Строгий» (только белый список) разрешает регистрацию исключительно с доменов из вашего белого списка — используйте его только для корпоративных/закрытых сайтов.',
            ],
            [
                'id'      => 'help-txt-logger',
                'tab'     => 'tab-txt-logger',
                'icon'    => 'dashicons-media-text',
                'title'   => '13. Модуль Логи IP (TXT)',
                'summary' => 'Зашифрованный журнал обращений посетителей (AES-256-CBC) с авто-ротацией и просмотром в админке.',
                'items'   => [
                    'Сохраняет дату, IP, метод, URI и User-Agent в защищённом файле в wp-content/ с шифрованием AES-256-CBC.',
                    'Можно исключать авторизованных администраторов и конкретные доверенные IP-адреса.',
                    'Поддерживает автоматическую ротацию при достижении лимита размера (в МБ) и безопасную выгрузку расшифрованного TXT-лога.',
                ],
                'tip'     => 'На высоконагруженных сайтах устанавливайте ограничение размера файла (например, 10–20 МБ), чтобы журнал не расходовал лишнее место на диске.',
            ],
            [
                'id'      => 'help-hardening',
                'tab'     => 'tab-hardening',
                'icon'    => 'dashicons-shield-alt',
                'title'   => '14. Безопасность / WAF, пароли, REST API и импорт/экспорт',
                'summary' => 'Комплексное усиление WordPress: политика паролей, REST API, User Enumeration, заголовки кэша, встроенный и пользовательский WAF.',
                'items'   => [
                    'Политика паролей: проверка сложности (мин. длина, регистры, цифры, спецсимволы, словарь слабых паролей), память паролей (запрет повторения последних N паролей — хранятся только солёные хеши), срок действия пароля (постоянно или принудительная смена раз в N дней для выбранных ролей).',
                    'REST API и уязвимые функции: 4 режима REST API (стандартный / авторизованные / админы / отключён) + исключения маршрутов, удаление HTTP-заголовка Link и тега wp-json из <head>, отключение XML-RPC, скрытие версии WP, очистка RSD/WLW/Emoji, запрет редактора файлов, отключение Pingback и защитные HTTP-заголовки.',
                    'User Enumeration: блокировка /?author=N (403 или 301), скрытие /wp-json/wp/v2/users, удаление пользователей из XML Sitemap и oEmbed, обезличивание ошибок входа.',
                    'Заголовки Expires и Last-Modified: заменяет устаревшие даты WordPress (вкл. 1984 год) на актуальные GMT-даты для публичных GET/HEAD ответов (с опциональной поддержкой 304 Not Modified). Не применяется на страницах ошибок >= 400.',
                    'Встроенный WAF (6 групп, 24 сигнатуры): SQLi, XSS, LFI/Path Traversal, RCE/Log4Shell, опасные параметры/CRLF и протокольные аномалии. Поддерживает режимы «Логировать», «Блокировать 403» и «Блокировать + автобан IP».',
                    'Свои правила WAF: формат «область | тип | шаблон | пояснение» (области: all, uri, query, post, ua; типы: contains, regex) или просто подстрока. Есть быстрый конструктор, валидатор синтаксиса/ReDoS, тестер строк и отдельное окно со списком всех правил WAF.',
                    'Импорт / Экспорт JSON: перенос всех параметров плагина и модулей между сайтами со строгой схемой валидации.',
                ],
                'tip'     => 'Все защитные опции этой вкладки по умолчанию выключены. Рекомендуется сначала включить WAF в режиме «Только логировать», проверить журнал 1–2 дня и затем переключить в режим «Блокировать запрос (HTTP 403)».',
            ],
            [
                'id'      => 'help-status',
                'tab'     => 'tab-status',
                'icon'    => 'dashicons-info',
                'title'   => '15. Статус, кэш, Redis и Nginx',
                'summary' => 'Диагностика состояния всех подсистем, резервные копии .htaccess, очистка кэша и экспорт конфига Nginx.',
                'items'   => [
                    'Отображает доступность .htaccess, статус Redis, дату последнего бэкапа, время следующего запуска CRON и состояние модулей.',
                    'Очистка кэша поддерживает WP Super Cache, W3 Total Cache, WP Rocket, LiteSpeed Cache, Autoptimize, Breeze, WP Fastest Cache и Redis.',
                    'Генерация Nginx-правил создаёт готовый файл wp-content/asb_nginx.conf со списком deny и лимитами запросов.',
                ],
                'tip'     => 'При использовании Redis плагин удаляет только собственные ключи или кеш по нажатию кнопки, не создавая лишних соединений, если опция Redis выключена.',
            ],
            [
                'id'      => 'help-api-cli',
                'tab'     => '',
                'icon'    => 'dashicons-editor-code',
                'title'   => '16. Автоматизация: REST API и WP-CLI',
                'summary' => 'Управление блокировками и статистикой из внешних скриптов, SIEM-систем и терминала сервера.',
                'items'   => [
                    'REST API (требует права администратора manage_options): GET /wp-json/asb/v1/blocked-ips, POST /wp-json/asb/v1/block-ip, DELETE /wp-json/asb/v1/unblock-ip, GET /wp-json/asb/v1/stats.',
                    'WP-CLI команды: wp asb status, wp asb block <ip> [--reason=...], wp asb unblock <ip>, wp asb list, wp asb update-lists.',
                    'Собственный маршрут asb/v1 остаётся доступным администраторам даже при включении ограничения REST API.',
                ],
                'tip'     => 'Для внешней авторизации по REST API используйте стандартные Application Passwords WordPress (Профиль → Пароли приложений).',
            ],
            [
                'id'      => 'help-seo-noindex',
                'tab'     => 'tab-manage-blocks',
                'icon'    => 'dashicons-search',
                'title'   => '17. SEO и индексация: почему мог появляться noindex после блокировки',
                'summary' => 'Разбор причин появления директивы noindex в поисковых системах и встроенная защита от отравления кэша.',
                'items'   => [
                    'Причина 1 — тег meta robots noindex на странице блокировки: ранее шаблон block-page.php выводил <meta name="robots" content="noindex, nofollow">, а стандартная функция WordPress wp_die() (в WAF и User Enumeration) автоматически добавляла <meta name="robots" content="noindex, follow">.',
                    'Причина 2 — отравление кэша страниц (Page Cache Poisoning): без констант DONOTCACHEPAGE / LSCACHE_NO_CACHE и заголовков Cache-Control: private, no-store, CDN-Cache-Control: no-store, X-Accel-Expires: 0 плагины кэширования (WP Rocket, LiteSpeed, W3TC, WP Super Cache, Nginx FastCGI, Cloudflare) могли закэшировать экран блокировки (с noindex) для обычного URL страницы и затем отдать его поисковому роботу.',
                    'Причина 3 — блокировка IP поискового робота или прокси: при строгих внешних списках или гео-блокировке IP бота мог получить страницу блокировки с noindex. Поисковые системы и так не индексируют ответы HTTP 403, но тег noindex при утечке кода 200 или кэшировании мгновенно выбрасывает страницу из индекса.',
                    'Что исправлено в плагине: тег <meta name="robots" content="noindex"> полностью удалён со страниц блокировки и WAF/User Enumeration; принудительно выставляются DONOTCACHEPAGE, DONOTCACHEOBJECT, DONOTCACHEDB, LSCACHE_NO_CACHE, удаляется X-Robots-Tag и отправляются заголовки private, no-store, no-cache, X-LiteSpeed-Cache-Control: no-cache, X-Accel-Expires: 0, CDN-Cache-Control: no-store.',
                ],
                'tip'     => 'После обновления плагина обязательно очистите кэш сайта (WP Rocket / LiteSpeed / Cloudflare / Nginx) и отправьте затронутые URL на переобход в Google Search Console и Яндекс Вебмастере.',
            ],
        ];
    }

    public function render_tab_content($asb) {
        $categories = self::get_help_categories();
        ?>
        <div id="tab-help" class="asb-tab-content">
            <div class="asb-tab-header">
                <h2>Справочник и помощь по всем разделам плагина</h2>
                <div class="asb-btn-group">
                    <button type="button" id="asb-help-expand-all" class="asb-btn asb-btn-sm">Развернуть все</button>
                    <button type="button" id="asb-help-collapse-all" class="asb-btn asb-btn-sm">Свернуть все</button>
                </div>
            </div>

            <div class="asb-alert asb-alert-info">
                Здесь собраны подробные инструкции, форматы записей и практические рекомендации по каждой вкладке и модулю <strong>Advanced Security IP Blocker</strong>. Используйте поиск ниже для быстрого перехода к нужной теме.
            </div>

            <!-- Поиск и быстрое оглавление -->
            <div class="asb-card">
                <div class="asb-toolbar" style="margin-bottom:14px;">
                    <div class="asb-toolbar-group" style="flex:1;min-width:260px;">
                        <input type="search" id="asb-help-search" class="asb-input" style="width:100%;" placeholder="Поиск по справке (например: WAF, noindex, Cloudflare, пароль, CIDR, Telegram, REST API)...">
                    </div>
                    <div class="asb-toolbar-group">
                        <span class="description">Разделов найдено: <strong id="asb-help-count"><?php echo (int) count($categories); ?></strong> из <?php echo (int) count($categories); ?></span>
                    </div>
                </div>

                <div class="asb-help-toc" id="asb-help-toc">
                    <?php foreach ($categories as $cat) : ?>
                        <a href="#<?php echo esc_attr($cat['id']); ?>" class="asb-help-toc-link" data-target="<?php echo esc_attr($cat['id']); ?>">
                            <span class="dashicons <?php echo esc_attr($cat['icon']); ?>"></span>
                            <span><?php echo esc_html($cat['title']); ?></span>
                        </a>
                    <?php endforeach; ?>
                </div>
            </div>

            <!-- Список справочных разделов -->
            <div id="asb-help-sections">
                <?php foreach ($categories as $index => $cat) :
                    $search_text = strtolower(
                        $cat['title'] . ' ' . $cat['summary'] . ' ' . implode(' ', $cat['items']) . ' ' . $cat['tip']
                    );
                    ?>
                    <details id="<?php echo esc_attr($cat['id']); ?>"
                             class="asb-help-card"
                             data-search="<?php echo esc_attr($search_text); ?>"
                             <?php echo ($index === 0 || $cat['id'] === 'help-hardening' || $cat['id'] === 'help-seo-noindex') ? 'open' : ''; ?>>
                        <summary class="asb-help-card-summary">
                            <span class="asb-help-card-title">
                                <span class="dashicons <?php echo esc_attr($cat['icon']); ?>"></span>
                                <strong><?php echo esc_html($cat['title']); ?></strong>
                            </span>
                            <span class="asb-help-card-sub"><?php echo esc_html($cat['summary']); ?></span>
                        </summary>
                        <div class="asb-help-card-body">
                            <ul class="asb-help-list">
                                <?php foreach ($cat['items'] as $item) : ?>
                                    <li><?php echo esc_html($item); ?></li>
                                <?php endforeach; ?>
                            </ul>

                            <?php if (!empty($cat['tip'])) : ?>
                                <div class="asb-help-tip">
                                    <strong>Совет:</strong> <?php echo esc_html($cat['tip']); ?>
                                </div>
                            <?php endif; ?>

                            <?php if (!empty($cat['tab'])) : ?>
                                <div style="margin-top:12px;">
                                    <button type="button" class="asb-btn asb-btn-sm asb-btn-info asb-help-jump-tab" data-jump-tab="<?php echo esc_attr($cat['tab']); ?>">
                                        <span class="dashicons dashicons-external"></span> Перейти к настройкам этого раздела
                                    </button>
                                </div>
                            <?php endif; ?>
                        </div>
                    </details>
                <?php endforeach; ?>
            </div>

            <div id="asb-help-empty" class="asb-alert asb-alert-warning" style="display:none;margin-top:14px;">
                По вашему запросу ничего не найдено. Попробуйте изменить ключевые слова.
            </div>
        </div>
        <?php
    }
}

new ASB_Module_Help();
