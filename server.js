const express = require('express');
const session = require('express-session');
const bcrypt = require('bcrypt');
const path = require('path');
const otplib = require('otplib');
const qrcode = require('qrcode');
const db = require('./db');

const app = express();
const PORT = process.env.PORT || 3000;

// Middleware setup
app.set('view engine', 'ejs');
app.set('views', path.join(__dirname, 'views'));
app.use(express.static(path.join(__dirname, 'public')));
app.use(express.urlencoded({ extended: true }));
app.use(express.json());

// Session management (Using basic memory store for simplicity, but secure configuration)
app.use(session({
    secret: 'super-secure-secret-key-change-in-production',
    resave: false,
    saveUninitialized: false,
    cookie: {
        httpOnly: true,
        secure: false, // Set to true if using HTTPS
        maxAge: 1000 * 60 * 60 * 24 // 1 day
    }
}));

// Middleware to check if user is authenticated
function isAuthenticated(req, res, next) {
    if (req.session.userId) {
        return next();
    }
    res.redirect('/login');
}

// Routes

app.get('/', isAuthenticated, (req, res) => {
    db.get('SELECT username, two_factor_enabled FROM users WHERE id = ?', [req.session.userId], (err, row) => {
        if (err || !row) return res.redirect('/login');
        res.render('dashboard', { username: row.username, twoFactorEnabled: row.two_factor_enabled });
    });
});

app.get('/register', (req, res) => {
    res.render('register', { error: null });
});

app.post('/register', async (req, res) => {
    const { username, password } = req.body;

    // Basic validation
    if (!username || !password || password.length < 6) {
        return res.render('register', { error: 'Username and password (min 6 characters) are required.' });
    }

    try {
        const hashedPassword = await bcrypt.hash(password, 10);
        db.run('INSERT INTO users (username, password_hash) VALUES (?, ?)', [username, hashedPassword], function(err) {
            if (err) {
                if (err.message.includes('UNIQUE constraint failed')) {
                    return res.render('register', { error: 'Username already exists.' });
                }
                return res.render('register', { error: 'Error registering user.' });
            }
            res.redirect('/login');
        });
    } catch (error) {
        res.render('register', { error: 'Server error during registration.' });
    }
});

app.get('/login', (req, res) => {
    res.render('login', { error: null });
});

app.post('/login', (req, res) => {
    const { username, password } = req.body;

    db.get('SELECT * FROM users WHERE username = ?', [username], async (err, user) => {
        if (err || !user) {
            return res.render('login', { error: 'Invalid username or password.' });
        }

        const match = await bcrypt.compare(password, user.password_hash);
        if (!match) {
            return res.render('login', { error: 'Invalid username or password.' });
        }

        if (user.two_factor_enabled) {
            // Temporary session to indicate they passed step 1
            req.session.pendingUserId = user.id;
            return res.redirect('/login-2fa');
        } else {
            req.session.userId = user.id;
            res.redirect('/');
        }
    });
});

app.get('/login-2fa', (req, res) => {
    if (!req.session.pendingUserId) return res.redirect('/login');
    res.render('login-2fa', { error: null });
});

app.post('/login-2fa', (req, res) => {
    if (!req.session.pendingUserId) return res.redirect('/login');
    const { token } = req.body;

    db.get('SELECT two_factor_secret FROM users WHERE id = ?', [req.session.pendingUserId], (err, user) => {
        if (err || !user || !user.two_factor_secret) {
             return res.render('login-2fa', { error: 'Error verifying 2FA.' });
        }

        const isValid = otplib.authenticator.check(token, user.two_factor_secret);
        if (isValid) {
            req.session.userId = req.session.pendingUserId;
            delete req.session.pendingUserId;
            res.redirect('/');
        } else {
            res.render('login-2fa', { error: 'Invalid 2FA token.' });
        }
    });
});

app.get('/setup-2fa', isAuthenticated, (req, res) => {
    const secret = otplib.authenticator.generateSecret();
    
    // Temporarily store the secret in session until they verify it
    req.session.tempSecret = secret;

    db.get('SELECT username FROM users WHERE id = ?', [req.session.userId], (err, user) => {
        if (err || !user) return res.redirect('/');
        
        const otpauth = otplib.authenticator.keyuri(user.username, 'SecureLoginSystem', secret);
        
        qrcode.toDataURL(otpauth, (err, imageUrl) => {
            if (err) return res.redirect('/');
            res.render('setup-2fa', { qrcode: imageUrl, error: null });
        });
    });
});

app.post('/verify-2fa', isAuthenticated, (req, res) => {
    const { token } = req.body;
    const secret = req.session.tempSecret;

    if (!secret) return res.redirect('/setup-2fa');

    const isValid = otplib.authenticator.check(token, secret);

    if (isValid) {
        db.run('UPDATE users SET two_factor_secret = ?, two_factor_enabled = 1 WHERE id = ?', [secret, req.session.userId], (err) => {
            if (err) return res.render('setup-2fa', { error: 'Database error enabling 2FA.' });
            delete req.session.tempSecret;
            res.redirect('/');
        });
    } else {
        // We need to regenerate the QR code to re-render the page properly with the same temp secret
         db.get('SELECT username FROM users WHERE id = ?', [req.session.userId], (err, user) => {
            if (err || !user) return res.redirect('/');
            const otpauth = otplib.authenticator.keyuri(user.username, 'SecureLoginSystem', secret);
            qrcode.toDataURL(otpauth, (err, imageUrl) => {
                 res.render('setup-2fa', { qrcode: imageUrl, error: 'Invalid token. Try again.' });
            });
         });
    }
});

app.post('/logout', (req, res) => {
    req.session.destroy((err) => {
        res.redirect('/login');
    });
});

app.listen(PORT, () => {
    console.log(`Server is running on http://localhost:${PORT}`);
});
