# SecureApp — MySQL Edition

Same frontend, fully relational MySQL backend replacing MongoDB.

---

## Project Structure

```text
secureapp-mysql/
├── frontend/
│   ├── index.html          ← Markup only
│   ├── style.css           ← All styles
│   └── app.js              ← All logic, API calls, DOM rendering
│
└── backend/
    ├── server.js                           ← Express setup, middleware, route mounting
    ├── package.json
    ├── .env.example                        ← Copy to .env and fill in values
    │
    ├── config/
    │   └── db.js                           ← mysql2 connection pool + connectDB()
    │
    ├── database/
    │   ├── migrate.js                      ← CREATE TABLE statements (run once)
    │   └── seed.js                         ← Insert sample users (optional)
    │
    ├── models/
    │   ├── User.js                         ← All SQL queries for users table
    │   └── Activity.js                     ← All SQL queries for activity table
    │
    ├── controllers/
    │   ├── authController.js               ← register / login / logout / me
    │   └── activityController.js           ← getActivity
    │
    ├── routes/
    │   ├── authRoutes.js                   ← POST /api/auth/*  GET /api/auth/me
    │   └── activityRoutes.js              ← GET /api/activity
    │
    └── middleware/
        ├── authMiddleware.js               ← requireAuth session guard
        ├── validationMiddleware.js         ← express-validator input rules
        ├── sanitizeMiddleware.js           ← SQL pattern stripping (extra layer)
        └── rateLimiter.js                  ← Brute-force protection
```

---

## Database Schema

```sql
-- users
CREATE TABLE users (
  id            INT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
  username      VARCHAR(32)  NOT NULL UNIQUE,
  email         VARCHAR(100) NOT NULL UNIQUE,
  password_hash VARCHAR(255) NOT NULL,     -- bcrypt hash, never plain text
  role          ENUM('user','admin') DEFAULT 'user',
  created_at    TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
  updated_at    TIMESTAMP DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP
);

-- sessions (auto-created by express-mysql-session)
CREATE TABLE sessions (
  session_id  VARCHAR(128) PRIMARY KEY,
  expires     INT UNSIGNED NOT NULL,
  data        MEDIUMTEXT
);

-- activity (FK → users.id with CASCADE DELETE)
CREATE TABLE activity (
  id         INT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
  user_id    INT UNSIGNED NOT NULL REFERENCES users(id),
  type       ENUM('register','login','logout','other') DEFAULT 'other',
  message    VARCHAR(200) NOT NULL,
  created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);
```

---

## API Endpoints

| Method | Endpoint             | Auth | Description                        |
|--------|----------------------|------|------------------------------------|
| POST   | /api/auth/register   | No   | Create account                     |
| POST   | /api/auth/login      | No   | Sign in, sets session cookie       |
| POST   | /api/auth/logout     | Yes  | Destroy session                    |
| GET    | /api/auth/me         | Yes  | Return current user from session   |
| GET    | /api/activity        | Yes  | Get last 10 activity records       |
| GET    | /api/health          | No   | Server + DB health check           |

---

## Setup & Run

### Prerequisites

- Node.js 18+
- MySQL 8.0+ running locally (or remote)

### 1. Create the MySQL database

```sql
CREATE DATABASE secureapp
  CHARACTER SET utf8mb4
  COLLATE utf8mb4_unicode_ci;
```

### 2. Backend

```bash
cd backend

# Install dependencies
npm install

# Configure environment
cp .env.example .env
# Edit .env — set DB_HOST, DB_USER, DB_PASSWORD, DB_NAME, SESSION_SECRET

# Create tables
npm run migrate

# (Optional) Insert sample users for testing
npm run seed

# Start in development mode (auto-reload)
npm run dev

# Start in production
npm start
```

### 3. Frontend

```bash
cd frontend
npx http-server . -p 3000
# Open http://localhost:3000
```

---

## Security Layers

| Threat              | Mitigation                                                                    |
|---------------------|-------------------------------------------------------------------------------|
| **SQL Injection**   | mysql2 prepared statements (`?` placeholders) in ALL queries                  |
| **SQL Injection**   | express-validator pattern checks reject malformed input before DB             |
| **SQL Injection**   | sanitizeMiddleware.js strips known SQL keywords/patterns as backstop          |
| **XSS**             | `textContent` only in frontend JS; `escapeHtml()` utility; CSP via Helmet     |
| **Weak passwords**  | bcrypt 12 rounds — never stored plain                                         |
| **Brute force**     | 10 auth attempts / 15 min / IP (express-rate-limit)                           |
| **Session fixation**| `session.regenerate()` called on every login                                  |
| **Session theft**   | `httpOnly`, `secure` (prod), `sameSite: lax` cookie flags                     |
| **Enumeration**     | Generic "Invalid credentials" for both wrong user and wrong password          |
| **Large payloads**  | Body parser limited to 10 KB                                                  |
| **Clickjacking**    | `X-Frame-Options` via Helmet                                                  |
| **MIME sniffing**   | `X-Content-Type-Options: nosniff` via Helmet                                  |

---

## Key Differences vs MongoDB Version

| Aspect            | MongoDB version           | MySQL version                             |
|-------------------|---------------------------|-------------------------------------------|
| DB driver         | Mongoose ODM              | mysql2 (raw SQL + pool)                   |
| Schema            | `mongoose.Schema`         | `CREATE TABLE` in `database/migrate.js`   |
| Queries           | Mongoose methods          | Parameterised SQL in model functions      |
| Session store     | connect-mongo             | express-mysql-session (sessions table)    |
| Injection defence | mongo-sanitize            | Prepared statements + sanitizeMiddleware  |
| Relationships     | Referenced ObjectIds      | Foreign key with CASCADE DELETE           |
| Extra script      | —                         | `npm run migrate` before first run        |
