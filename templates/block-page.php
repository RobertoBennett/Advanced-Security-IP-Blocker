<?php
/**
 * Template: 418 Teapot Block Screen.
 *
 * @var string $message Escaped reason text.
 */

defined('ABSPATH') || exit;
?>
<!DOCTYPE html>
<html lang="ru">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <!-- Намеренно не выводим meta robots noindex: ответ отдаётся с HTTP 403 и запретом кэширования, чтобы исключить случайную деиндексацию страниц в поисковых системах -->
    <title>418 - Я чайник</title>
    <style>
        * { margin: 0; padding: 0; box-sizing: border-box; }
        body {
            font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
            background: linear-gradient(135deg, #1a1a2e 0%, #16213e 100%);
            color: #fff;
            min-height: 100vh;
            display: flex;
            align-items: center;
            justify-content: center;
            padding: 20px;
        }
        .container {
            text-align: center;
            padding: 40px;
            max-width: 600px;
            background: rgba(255, 255, 255, 0.05);
            border-radius: 20px;
            box-shadow: 0 15px 35px rgba(0, 0, 0, 0.3);
        }
        .teapot-image {
            max-width: 300px;
            width: 100%;
            height: auto;
            margin: 0 auto 30px;
            border-radius: 15px;
            display: block;
            box-shadow: 0 10px 25px rgba(0, 0, 0, 0.4);
        }
        h1 { font-size: 48px; margin-bottom: 15px; color: #ffcc00; text-shadow: 0 2px 10px rgba(255, 204, 0, 0.3); }
        .status-code { display: inline-block; background: rgba(255, 204, 0, 0.15); padding: 5px 15px; border-radius: 30px; margin-bottom: 20px; font-weight: bold; color: #ffcc00; }
        p { font-size: 18px; color: #a0a0a0; line-height: 1.6; margin-bottom: 20px; }
        .message { background: rgba(255, 204, 0, 0.1); border: 1px solid rgba(255, 204, 0, 0.3); border-radius: 12px; padding: 25px; margin-top: 25px; font-style: italic; }
        .protocol-info { margin-top: 25px; padding-top: 20px; border-top: 1px solid rgba(255, 255, 255, 0.1); font-size: 14px; color: #888; }
        @media (max-width: 480px) { .container { padding: 25px; } h1 { font-size: 36px; } .teapot-image { max-width: 250px; } }
    </style>
</head>
<body>
    <div class="container">
        <img src="https://sexandrelationships.ru/wp-content/uploads/2025/12/69429e6948a7d-1765973609.webp"
             alt="Чайник"
             class="teapot-image"
             onerror="this.style.display='none';">
        <h1>418</h1>
        <div class="status-code">I'm a teapot</div>
        <p>Извините, я всего лишь чайник и не могу выполнить ваш запрос.</p>
        <div class="message"><?php echo $message; ?></div>
        <div class="protocol-info">RFC 2324: Hyper Text Coffee Pot Control Protocol (HTCPCP/1.0)</div>
    </div>
</body>
</html>
