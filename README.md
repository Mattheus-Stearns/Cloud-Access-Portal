# Cloud Access Portal

A secure, production-grade web application built from scratch to manage user permissions and authorized file distribution from NextCloud. The platform features role-based access control, a comprehensive admin monitoring dashboard, and an automated deployment pipeline.

## 🚀 Key Features

*   **Custom File Streaming:** Seamless integration with NextCloud APIs, delivering large-file downloads in **under 3 seconds**.
*   **Role-Based Security:** Robust user authentication and session tracking powered by Flask-Security and Flask-Session.
*   **Admin Dashboard:** Real-time analytics and monitoring of active user sessions and download history using SQLAlchemy aggregations.
*   **Production Infrastructure:** Deployed on a DigitalOcean VPS droplet using Nginx as a reverse proxy, Gunicorn as the WSGI server, and SSL/TLS encryption.
*   **15-Second CI/CD:** Fully automated test and deployment pipeline via GitHub Actions.

## 🛠️ Tech Stack

*   **Backend:** Python, Flask, Flask-Security, Flask-Session
*   **Database:** PostgreSQL, SQLAlchemy (ORMs and Aggregations)
*   **Infrastructure:** DigitalOcean VPS, Nginx, Gunicorn, SSL/TLS (HTTPS)
*   **DevOps:** GitHub Actions (CI/CD)

## 🏗️ Architecture Overview

```text
[ Client ] ---> [ HTTPS (SSL/TLS) ] ---> [ Nginx Reverse Proxy ]
                                                    |
                                                    v
[ PostgreSQL ] <--- [ SQLAlchemy ] <--- [ Gunicorn / Flask App ] ---> [ NextCloud API ]
```

## ⚙️ Installation & Local Setup

### Prerequisites
*   Python 3.10+
*   PostgreSQL Database
*   NextCloud Instance & API Credentials

### 1. Clone the Repository
```bash
git clone https://github.com
cd cloud-access-portal
```

### 2. Environment Configuration
Create a `.env` file in the root directory:
```env
FLASK_APP=app.py
FLASK_ENV=development
SECRET_KEY=your_super_secret_key
DATABASE_URL=postgresql://username:password@localhost:5432/yourdatabase
NEXTCLOUD_URL=https://your-nextcloud-instance.com
NEXTCLOUD_USER=your_api_user
NEXTCLOUD_PASSWORD=your_api_password
```

### 3. Install Dependencies & Run
```bash
python3 -m venv venv
source venv/bin/activate
pip install -r requirements.txt
flask run
```

## 🤖 CI/CD Pipeline

The application uses **GitHub Actions** to handle production deployments seamlessly. On every push to the `main` branch, the workflow:
1. Installs dependencies and runs the test suite.
2. Connects to the DigitalOcean VPS via SSH.
3. Pulls the latest code, updates the virtual environment, and restarts Gunicorn.
4. Completes the full deployment lifecycle in an average of **15 seconds**.
