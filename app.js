const express = require('express');
const pg = require('pg')
const pool = new pg.Pool({
    connectionString: process.env.CONNECTION_STRING
})
const crypto = require('node:crypto');
const { query, validationResult, check, body } = require('express-validator');
const session = require('express-session');
const pg_store = require('connect-pg-simple')(session);
const passport = require('passport');
const localPassport = require('passport-local');
const { log } = require('node:console');

const localStrategy = new localPassport(async (username, password, cb) => {

    const user = (await pool.query('select * from users where email=$1', [username])).rows[0];

    if (!user) {
        return cb(null, false, { message: "we don't have this email " });
    }
    let salt = user.salt;
    let hash = crypto.pbkdf2Sync(password, salt, 10000, 64, 'sha512');
    let res = await pool.query('select * from users where email=$1 and password=$2', [username, hash.toString('hex')]);
    res = res.rows[0];
    if (!res) return cb(null, false, { message: "Wrong Password" });
    return cb(null, user);
})

passport.use(localStrategy);

passport.serializeUser((user, done) => { done(null, { id: user.id, member: user.member }) });
passport.deserializeUser(async (user, done) => {
    let res = await pool.query('select * from users where id=$1', [user.id]);
    done(null, res.rows[0]);
})

const store = new pg_store({
    createTableIfMissing: true,
    pool: pool,
});

const sessions = session({
    secret: 'super',
    saveUninitialized: false,
    resave: false,
    store: store,
    cookie: { maxAge: 1000 * 60 * 60 },
    unset: 'destroy',
})

const checkEmail = (field) => {
    return body(field).notEmpty().isEmail({ domain_specific_validation: ['hotmail.com', 'gmail.com'] });
}

const checkPassword = (field) => {
    return body(field).notEmpty();
}

const app = express();

app.use(sessions);
app.set('view engine', 'ejs');
app.use(passport.authenticate('session'));

app.get('/', async (req, res) => {
    if (!req.user) {
        res.redirect('/login');
        return;
    }
    let posts = await pool.query('select email,message from posts join users on users.id=posts.user_id')
    posts = posts.rows;
    res.render('home', { user: req.user, posts: posts })
})

app.get('/signup', (req, res) => {
    res.render('signup.ejs');
})

app.post('/signup', express.urlencoded({ extended: true }), checkEmail('email'), checkPassword('password'), async (req, res) => {
    const result = validationResult(req);
    if (result.errors.length != 0) {
        res.render('signup', { error: 'password must consist of every thing possible you can think of' });
        return;
    }
    let salt = crypto.randomBytes(8);
    salt = salt.toString('hex')
    let hash = crypto.pbkdf2Sync(req.body.password, salt, 10000, 64, 'sha512');
    hash = hash.toString('hex');
    let user = await pool.query('insert into users values(default,$1,$2,$3) returning *', [req.body.email, hash, salt]);
    user = user.rows[0];
    req.logIn(user, (err) => {
        res.redirect('/');
    });
})

app.get('/login', (req, res) => {
    res.render('login');
})

app.post('/post', express.urlencoded({ extended: true }), async (req, res) => {
    if (!req.user) res.redirect('/');
    await pool.query('insert into posts values (default,$1,$2)', [req.body.post, req.user.id]);
    res.redirect('/');
})

app.post('/login', express.urlencoded({ extended: true }), passport.authenticate('local', { failureRedirect: '/login' }), (req, res) => {
    if (req.user)
        res.redirect('/');
    else res.redirect('/login');
})

app.post('/secret', express.urlencoded({ extended: true }), async (req, res) => {
    if (!req.user) res.redirect('/');
    if (req.body.secret == 'cryptography') {
        await pool.query('update users set member =$1 where id=$2', [true, req.user.id]);
        req.session.passport.member = true;

    }
    res.redirect('/');

})
app.post('/logout', (req, res) => {
    if (!req.user) {
        res.redirect('/login');
    }
    req.logOut(() => {
        req.session.destroy(() => {
            res.clearCookie('connect.sid');
            res.redirect('/login');
        })

    });



})




app.listen(3000);