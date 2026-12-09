# 前端安全练习（本地版）

配合教程使用：教程正文在 `tutorial/index.html`（用浏览器直接打开即可）。所有练习只在你自己电脑上运行，不涉及任何真实网站。

## 1. 安装 Node.js（只需一次）

到 https://nodejs.org 下载 LTS 版本安装。装好后打开“终端”（Mac）或“命令提示符”（Windows），输入：

    node --version

能看到版本号（比如 v22.x）就说明装好了。

## 2. 启动练习服务器

在终端里进入这个文件夹，然后运行：

    cd 下载路径/frontend-security-labs
    node server.js

看到下面两行就成功了：

    正规网站已启动：  http://localhost:8000/
    攻击者网站已启动：http://127.0.0.1:9000/

用 Chrome 打开 http://localhost:8000/ ，就是练习目录。做练习时保持终端窗口开着，服务器日志会打印在里面。按 Ctrl+C 停止服务器。

## 3. 为什么要两个地址

- http://localhost:8000 扮演“正规网站”（银行、留言板等），页面顶部是蓝色条。
- http://127.0.0.1:9000 扮演“攻击者网站”，页面顶部是红色条。

两者端口和主机名都不同，浏览器会把它们当成两个不相关的网站，这样同源策略、SameSite Cookie、CSP、iframe 防护的效果都和真实环境一致。

## 4. 文件结构

    server.js        服务器（带详细注释，本身也是学习材料）
    site/            正规网站的页面（localhost:8000）
    evil/            攻击者网站的页面（127.0.0.1:9000）
    shared/          两个网站共用的文件（样式、sandbox 小组件）

## 5. 常见问题

- 端口被占用：报错里有 EADDRINUSE，说明 8000 或 9000 已被别的程序占用。关掉那个程序，或者改 server.js 顶部的 SITE_PORT / EVIL_PORT（改了端口，页面里写死的地址也要跟着改）。
- 改了数据想重来：在终端按 Ctrl+C，再运行 node server.js，所有留言、余额都会恢复初始状态。
- 推荐用 Chrome。第 4 章的有漏洞版银行用了 SameSite=None; Secure 的 Cookie，Chrome 和 Firefox 允许在 localhost 上使用，Safari 可能不行。
- 第 4 章如果攻击“没成功”：先确认已经在有漏洞版银行点过“登录”，并且用的是 Chrome 或 Firefox。
