import os
import secrets
from fastapi import FastAPI, Depends, HTTPException, status, Request
from fastapi.responses import JSONResponse
from fastapi.openapi.docs import get_swagger_ui_html
from fastapi.security import HTTPBasic, HTTPBasicCredentials, HTTPBearer, HTTPAuthorizationCredentials
from dotenv import load_dotenv
from database import get_db_connection, init_db
from models import UserCreate, TodoCreate, TodoUpdate
from auth import (limiter, verify_password, get_password_hash,
                  create_access_token, decode_access_token)
from slowapi.errors import RateLimitExceeded
from starlette.middleware.cors import CORSMiddleware

load_dotenv()

MODE = os.getenv("MODE", "DEV").upper()
if MODE not in ("DEV", "PROD"):
    raise ValueError("Invalid MODE. Must be DEV or PROD.")

app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None)
app.add_middleware(CORSMiddleware, allow_origins=["*"], allow_methods=["*"], allow_headers=["*"])
app.state.limiter = limiter

@app.exception_handler(RateLimitExceeded)
async def rate_limit_handler(request: Request, exc: RateLimitExceeded):
    return JSONResponse(status_code=429, content={"detail": "Too many requests"})

basic_security = HTTPBasic()
jwt_security = HTTPBearer()

@app.on_event("startup")
def startup():
    init_db()

@app.get("/openapi.json", include_in_schema=False)
def get_openapi(credentials: HTTPBasicCredentials = Depends(basic_security)):
    if MODE == "PROD":
        raise HTTPException(status_code=404, detail="Not Found")
    if not secrets.compare_digest(credentials.username, os.getenv("DOCS_USER", "dev")) or not secrets.compare_digest(credentials.password, os.getenv("DOCS_PASSWORD", "devpass")):
        raise HTTPException(status_code=401, detail="Unauthorized", headers={"WWW-Authenticate": "Basic"})
    return app.openapi()

@app.get("/docs", include_in_schema=False)
def get_docs(credentials: HTTPBasicCredentials = Depends(basic_security)):
    if MODE == "PROD":
        raise HTTPException(status_code=404, detail="Not Found")
    if not secrets.compare_digest(credentials.username, os.getenv("DOCS_USER", "dev")) or not secrets.compare_digest(credentials.password, os.getenv("DOCS_PASSWORD", "devpass")):
        raise HTTPException(status_code=401, detail="Unauthorized", headers={"WWW-Authenticate": "Basic"})
    return get_swagger_ui_html(openapi_url="/openapi.json", title="Docs")

@app.get("/redoc", include_in_schema=False)
def get_redoc():
    raise HTTPException(status_code=404, detail="Not Found")

@app.get("/login", include_in_schema=False)
def basic_login(credentials: HTTPBasicCredentials = Depends(basic_security)):
    db = get_db_connection()
    cursor = db.cursor()
    cursor.execute("SELECT username, password FROM users WHERE username=?", (credentials.username,))
    user = cursor.fetchone()
    db.close()
    if not user or not secrets.compare_digest(credentials.username, user[0]) or not verify_password(credentials.password, user[1]):
        raise HTTPException(status_code=401, detail="Invalid credentials", headers={"WWW-Authenticate": "Basic"})
    return {"message": f"Welcome,{credentials.username}!"}

@app.post("/register")
@limiter.limit("1/minute")
def register(request: Request, user_data: UserCreate):
    db = get_db_connection()
    cursor = db.cursor()
    cursor.execute("SELECT id FROM users WHERE username=?", (user_data.username,))
    if cursor.fetchone():
        db.close()
        raise HTTPException(status_code=409, detail="User already exists")
    hashed_pw = get_password_hash(user_data.password)
    cursor.execute("INSERT INTO users (username, password, role) VALUES (?, ?, ?)", (user_data.username, hashed_pw, "guest"))
    db.commit()
    db.close()
    return {"message": "New user created"}

@app.post("/login")
@limiter.limit("5/minute")
def login(request: Request, user_ UserCreate):
    db = get_db_connection()
    cursor = db.cursor()
    cursor.execute("SELECT username, password, role FROM users WHERE username=?", (user_data.username,))
    user = cursor.fetchone()
    db.close()
    if not user or not secrets.compare_digest(user_data.username, user[0]) or not verify_password(user_data.password, user[1]):
        raise HTTPException(status_code=401 if user else 404, detail="Authorization failed" if user else "User not found")
    token = create_access_token(data={"sub": user[0], "role": user[2]})
    return {"access_token": token, "token_type": "bearer"}

def get_current_user(credentials: HTTPAuthorizationCredentials = Depends(jwt_security)):
    payload = decode_access_token(credentials.credentials)
    username = payload.get("sub")
    role = payload.get("role")
    if username is None:
        raise HTTPException(status_code=401, detail="Invalid token")
    return {"username": username, "role": role}

def check_role(required_role: str):
    def role_checker(current_user: dict = Depends(get_current_user)):
        role_hierarchy = {"guest": 0, "user": 1, "admin": 2}
        if role_hierarchy.get(current_user["role"], -1) < role_hierarchy.get(required_role, 0):
            raise HTTPException(status_code=403, detail="Not enough permissions")
        return current_user
    return role_checker

@app.get("/protected_resource")
def protected_resource(current_user: dict = Depends(check_role("user"))):
    return {"message": "Access granted"}

@app.get("/admin/resource")
def admin_resource(current_user: dict = Depends(check_role("admin"))):
    return {"message": "Admin resource", "user": current_user["username"]}

@app.get("/user/resource")
def user_resource(current_user: dict = Depends(check_role("user"))):
    return {"message": "User resource", "user": current_user["username"]}

@app.get("/guest/resource")
def guest_resource(current_user: dict = Depends(check_role("guest"))):
    return {"message": "Guest resource", "user": current_user["username"]}

@app.post("/todos", status_code=201)
def create_todo(todo: TodoCreate):
    db = get_db_connection()
    cursor = db.cursor()
    cursor.execute("INSERT INTO todos (title, description, completed) VALUES (?, ?, ?)", (todo.title, todo.description, 0))
    todo_id = cursor.lastrowid
    db.commit()
    db.close()
    return {"id": todo_id, "title": todo.title, "description": todo.description, "completed": False}

@app.get("/todos/{todo_id}")
def read_todo(todo_id: int):
    db = get_db_connection()
    cursor = db.cursor()
    cursor.execute("SELECT id, title, description, completed FROM todos WHERE id=?", (todo_id,))
    todo = cursor.fetchone()
    db.close()
    if not todo:
        raise HTTPException(status_code=404, detail="Todo not found")
    return {"id": todo[0], "title": todo[1], "description": todo[2], "completed": bool(todo[3])}

@app.put("/todos/{todo_id}")
def update_todo(todo_id: int, todo_update: TodoUpdate):
    db = get_db_connection()
    cursor = db.cursor()
    cursor.execute("SELECT id FROM todos WHERE id=?", (todo_id,))
    if not cursor.fetchone():
        db.close()
        raise HTTPException(status_code=404, detail="Todo not found")
    update_fields = []
    values = []
    if todo_update.title is not None:
        update_fields.append("title=?")
        values.append(todo_update.title)
    if todo_update.description is not None:
        update_fields.append("description=?")
        values.append(todo_update.description)
    if todo_update.completed is not None:
        update_fields.append("completed=?")
        values.append(int(todo_update.completed))
    if not update_fields:
        db.close()
        raise HTTPException(status_code=400, detail="No fields to update")
    values.append(todo_id)
    query = f"UPDATE todos SET {', '.join(update_fields)} WHERE id=?"
    cursor.execute(query, values)
    db.commit()
    cursor.execute("SELECT id, title, description, completed FROM todos WHERE id=?", (todo_id,))
    updated = cursor.fetchone()
    db.close()
    return {"id": updated[0], "title": updated[1], "description": updated[2], "completed": bool(updated[3])}

@app.delete("/todos/{todo_id}")
def delete_todo(todo_id: int):
    db = get_db_connection()
    cursor = db.cursor()
    cursor.execute("SELECT id FROM todos WHERE id=?", (todo_id,))
    if not cursor.fetchone():
        db.close()
        raise HTTPException(status_code=404, detail="Todo not found")
    cursor.execute("DELETE FROM todos WHERE id=?", (todo_id,))
    db.commit()
    db.close()
    return {"message": "Todo deleted successfully"}