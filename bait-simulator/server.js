const http = require('http');
const fs = require('fs');
const path = require('path');

const PORT = 3000;
const BASE_DIR = __dirname;

const routes = {
    '/': 'login.html',
    '/login': 'login.html',
    '/login.html': 'login.html',
    '/cookie-bank': 'cookie-bank.html',
    '/cookie-bank.html': 'cookie-bank.html',
    '/search': 'search.html',
    '/search.html': 'search.html'
};

const server = http.createServer((req, res) => {
    const urlPath = req.url.split('?')[0];
    const fileName = routes[urlPath];

    if (!fileName) {
        res.writeHead(404, { 'Content-Type': 'text/plain' });
        res.end('Not Found. Try /login.html, /cookie-bank.html, or /search.html');
        return;
    }

    const filePath = path.join(BASE_DIR, fileName);
    fs.readFile(filePath, 'utf8', (err, data) => {
        if (err) {
            res.writeHead(500, { 'Content-Type': 'text/plain' });
            res.end('Error loading page');
            return;
        }
        res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
        res.end(data);
    });
});

server.listen(PORT, () => {
    console.log(`ExtWatch Bait Server running at http://localhost:${PORT}`);
    console.log(`Pages available:`);
    console.log(`  - http://localhost:${PORT}/login.html`);
    console.log(`  - http://localhost:${PORT}/cookie-bank.html`);
    console.log(`  - http://localhost:${PORT}/search.html?q=confidential+medical+record`);
});