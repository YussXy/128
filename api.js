// api.js - Backend lengkap 1 file untuk Vercel serverless
import jwt from 'jsonwebtoken';
import bcrypt from 'bcryptjs';

// Konfigurasi
const JWT_SECRET = process.env.JWT_SECRET || 'rahasia-default-ganti-sekarang-juga';
const ADMIN_USERNAME = process.env.ADMIN_USERNAME || 'admin';
const ADMIN_PASSWORD_HASH = process.env.ADMIN_PASSWORD_HASH;
const ADMIN_PASSWORD = process.env.ADMIN_PASSWORD || 'admin123';

// In-memory storage (akan reset setiap redeploy)
let websiteStatus = true; // true = buka, false = tutup

// Helper: verify password
function verifyPassword(password) {
    if (ADMIN_PASSWORD_HASH) {
        return bcrypt.compareSync(password, ADMIN_PASSWORD_HASH);
    }
    return password === ADMIN_PASSWORD;
}

// Helper: verify token
function verifyToken(authHeader) {
    const token = authHeader?.startsWith('Bearer ') ? authHeader.slice(7) : null;
    if (!token) return null;
    try {
        return jwt.verify(token, JWT_SECRET);
    } catch {
        return null;
    }
}

// Handler utama
export default async function handler(req, res) {
    // CORS headers
    res.setHeader('Access-Control-Allow-Origin', '*');
    res.setHeader('Access-Control-Allow-Methods', 'GET, POST, OPTIONS');
    res.setHeader('Access-Control-Allow-Headers', 'Content-Type, Authorization');

    if (req.method === 'OPTIONS') {
        return res.status(200).end();
    }

    const { path } = req.query;
    const url = req.url?.split('?')[0] || '';

    // ========== ROUTING ==========
    
    // GET /api/status - Cek status website (public)
    if (url === '/api/status' && req.method === 'GET') {
        return res.status(200).json({ 
            success: true, 
            isOpen: websiteStatus,
            message: websiteStatus ? 'Website sedang buka' : 'Website sedang tutup'
        });
    }

    // POST /api/login - Login admin
    if (url === '/api/login' && req.method === 'POST') {
        const { username, password } = req.body || {};
        
        if (!username || !password) {
            return res.status(400).json({ success: false, error: 'Username dan password wajib diisi' });
        }
        
        if (username !== ADMIN_USERNAME) {
            return res.status(401).json({ success: false, error: 'Username atau password salah' });
        }
        
        if (!verifyPassword(password)) {
            return res.status(401).json({ success: false, error: 'Username atau password salah' });
        }
        
        const token = jwt.sign({ username, role: 'admin' }, JWT_SECRET, { expiresIn: '7d' });
        
        return res.status(200).json({ 
            success: true, 
            token,
            message: 'Login berhasil'
        });
    }

    // GET /api/verify - Verify token (admin)
    if (url === '/api/verify' && req.method === 'GET') {
        const decoded = verifyToken(req.headers.authorization);
        if (!decoded) {
            return res.status(401).json({ success: false, error: 'Token tidak valid' });
        }
        return res.status(200).json({ success: true, valid: true, user: decoded });
    }

    // POST /api/toggle - Buka/tutup website (admin only)
    if (url === '/api/toggle' && req.method === 'POST') {
        const decoded = verifyToken(req.headers.authorization);
        if (!decoded) {
            return res.status(401).json({ success: false, error: 'Unauthorized' });
        }
        
        const { action } = req.body || {};
        
        if (action !== 'open' && action !== 'close') {
            return res.status(400).json({ success: false, error: 'Action harus "open" atau "close"' });
        }
        
        websiteStatus = action === 'open';
        
        return res.status(200).json({ 
            success: true, 
            isOpen: websiteStatus,
            message: `Website ${websiteStatus ? 'dibuka' : 'ditutup'}`
        });
    }

    // 404 - Endpoint tidak ditemukan
    return res.status(404).json({ 
        success: false, 
        error: 'Endpoint tidak ditemukan',
        available_endpoints: ['/api/status', '/api/login', '/api/verify', '/api/toggle']
    });
}