from fastapi import FastAPI, APIRouter, HTTPException, Depends, status
from fastapi.security import HTTPBearer, HTTPAuthorizationCredentials
from dotenv import load_dotenv
from starlette.middleware.cors import CORSMiddleware
from motor.motor_asyncio import AsyncIOMotorClient
import os
import logging
from pathlib import Path
from pydantic import BaseModel, Field, ConfigDict, EmailStr
from typing import List, Optional, Dict
from datetime import datetime, timezone, timedelta
from passlib.context import CryptContext
import jwt

ROOT_DIR = Path(__file__).parent
load_dotenv(ROOT_DIR / '.env')

mongo_url = os.environ['MONGO_URL']
client = AsyncIOMotorClient(mongo_url)
db = client[os.environ['DB_NAME']]

app = FastAPI()
api_router = APIRouter(prefix="/api")

pwd_context = CryptContext(schemes=["bcrypt"], deprecated="auto")
security = HTTPBearer()
JWT_SECRET = os.environ.get('JWT_SECRET', 'your-secret-key-change-in-production')
JWT_ALGORITHM = "HS256"
JWT_EXPIRATION_HOURS = 168

def hash_password(password: str) -> str:
    return pwd_context.hash(password)

def verify_password(plain_password: str, hashed_password: str) -> bool:
    return pwd_context.verify(plain_password, hashed_password)

def create_access_token(data: dict) -> str:
    to_encode = data.copy()
    expire = datetime.now(timezone.utc) + timedelta(hours=JWT_EXPIRATION_HOURS)
    to_encode.update({"exp": expire})
    return jwt.encode(to_encode, JWT_SECRET, algorithm=JWT_ALGORITHM)

async def get_current_user(credentials: HTTPAuthorizationCredentials = Depends(security)) -> dict:
    token = credentials.credentials
    try:
        payload = jwt.decode(token, JWT_SECRET, algorithms=[JWT_ALGORITHM])
        user_id = payload.get("user_id")
        if user_id is None:
            raise HTTPException(status_code=401, detail="Invalid token")
        user = await db.users.find_one({"id": user_id}, {"_id": 0})
        if user is None:
            raise HTTPException(status_code=401, detail="User not found")
        return user
    except jwt.ExpiredSignatureError:
        raise HTTPException(status_code=401, detail="Token expired")
    except jwt.InvalidTokenError:
        raise HTTPException(status_code=401, detail="Invalid token")

class UserRegister(BaseModel):
    name: str
    email: EmailStr
    password: str

class UserLogin(BaseModel):
    email: EmailStr
    password: str

class User(BaseModel):
    model_config = ConfigDict(extra="ignore")
    id: str
    name: str
    email: EmailStr
    created_at: str

class AuthResponse(BaseModel):
    token: str
    user: User

class GroupCreate(BaseModel):
    name: str
    member_emails: List[str] = Field(default_factory=list)

class Group(BaseModel):
    model_config = ConfigDict(extra="ignore")
    id: str
    name: str
    created_by: str
    member_ids: List[str]
    created_at: str

class GroupWithMembers(BaseModel):
    model_config = ConfigDict(extra="ignore")
    id: str
    name: str
    created_by: str
    members: List[User]
    created_at: str

class ExpenseSplitInput(BaseModel):
    user_id: str
    amount: int

class ExpenseCreate(BaseModel):
    group_id: str
    description: str
    amount: int
    paid_by: str
    splits: List[ExpenseSplitInput]

class ExpenseSplit(BaseModel):
    model_config = ConfigDict(extra="ignore")
    user_id: str
    amount: int

class Expense(BaseModel):
    model_config = ConfigDict(extra="ignore")
    id: str
    group_id: str
    description: str
    amount: int
    paid_by: str
    splits: List[ExpenseSplit]
    created_at: str

class ExpenseWithDetails(BaseModel):
    model_config = ConfigDict(extra="ignore")
    id: str
    group_id: str
    description: str
    amount: int
    paid_by_user: User
    splits: List[Dict]
    created_at: str

class SettlementCreate(BaseModel):
    group_id: str
    from_user_id: str
    to_user_id: str
    amount: int

class Settlement(BaseModel):
    model_config = ConfigDict(extra="ignore")
    id: str
    group_id: str
    from_user_id: str
    to_user_id: str
    amount: int
    created_at: str

class SettlementWithDetails(BaseModel):
    model_config = ConfigDict(extra="ignore")
    id: str
    group_id: str
    from_user: User
    to_user: User
    amount: int
    created_at: str

class Balance(BaseModel):
    user: User
    balance: int

class DebtEdge(BaseModel):
    from_user: User
    to_user: User
    amount: int

class BalanceResponse(BaseModel):
    balances: List[Balance]
    debts: List[DebtEdge]

@api_router.post("/auth/register", response_model=AuthResponse)
async def register(user_input: UserRegister):
    existing = await db.users.find_one({"email": user_input.email}, {"_id": 0})
    if existing:
        raise HTTPException(status_code=400, detail="Email already registered")
    
    from uuid import uuid4
    user_id = str(uuid4())
    user_doc = {
        "id": user_id,
        "name": user_input.name,
        "email": user_input.email,
        "password_hash": hash_password(user_input.password),
        "created_at": datetime.now(timezone.utc).isoformat()
    }
    await db.users.insert_one(user_doc)
    
    token = create_access_token({"user_id": user_id})
    user = User(
        id=user_id,
        name=user_input.name,
        email=user_input.email,
        created_at=user_doc["created_at"]
    )
    return AuthResponse(token=token, user=user)

@api_router.post("/auth/login", response_model=AuthResponse)
async def login(user_input: UserLogin):
    user_doc = await db.users.find_one({"email": user_input.email}, {"_id": 0})
    if not user_doc or not verify_password(user_input.password, user_doc["password_hash"]):
        raise HTTPException(status_code=401, detail="Invalid credentials")
    
    token = create_access_token({"user_id": user_doc["id"]})
    user = User(
        id=user_doc["id"],
        name=user_doc["name"],
        email=user_doc["email"],
        created_at=user_doc["created_at"]
    )
    return AuthResponse(token=token, user=user)

@api_router.get("/auth/me", response_model=User)
async def get_me(current_user: dict = Depends(get_current_user)):
    return User(**current_user)

@api_router.post("/groups", response_model=GroupWithMembers)
async def create_group(group_input: GroupCreate, current_user: dict = Depends(get_current_user)):
    from uuid import uuid4
    group_id = str(uuid4())
    
    member_ids = [current_user["id"]]
    for email in group_input.member_emails:
        user = await db.users.find_one({"email": email}, {"_id": 0})
        if user and user["id"] not in member_ids:
            member_ids.append(user["id"])
    
    group_doc = {
        "id": group_id,
        "name": group_input.name,
        "created_by": current_user["id"],
        "member_ids": member_ids,
        "created_at": datetime.now(timezone.utc).isoformat()
    }
    await db.groups.insert_one(group_doc)
    
    members = []
    for mid in member_ids:
        user = await db.users.find_one({"id": mid}, {"_id": 0})
        if user:
            members.append(User(**user))
    
    return GroupWithMembers(
        id=group_id,
        name=group_input.name,
        created_by=current_user["id"],
        members=members,
        created_at=group_doc["created_at"]
    )

@api_router.get("/groups", response_model=List[GroupWithMembers])
async def get_groups(current_user: dict = Depends(get_current_user)):
    groups_cursor = db.groups.find({"member_ids": current_user["id"]}, {"_id": 0})
    groups = await groups_cursor.to_list(1000)
    
    result = []
    for group in groups:
        members = []
        for mid in group["member_ids"]:
            user = await db.users.find_one({"id": mid}, {"_id": 0})
            if user:
                members.append(User(**user))
        result.append(GroupWithMembers(
            id=group["id"],
            name=group["name"],
            created_by=group["created_by"],
            members=members,
            created_at=group["created_at"]
        ))
    return result

@api_router.get("/groups/{group_id}", response_model=GroupWithMembers)
async def get_group(group_id: str, current_user: dict = Depends(get_current_user)):
    group = await db.groups.find_one({"id": group_id}, {"_id": 0})
    if not group:
        raise HTTPException(status_code=404, detail="Group not found")
    if current_user["id"] not in group["member_ids"]:
        raise HTTPException(status_code=403, detail="Not a member of this group")
    
    members = []
    for mid in group["member_ids"]:
        user = await db.users.find_one({"id": mid}, {"_id": 0})
        if user:
            members.append(User(**user))
    
    return GroupWithMembers(
        id=group["id"],
        name=group["name"],
        created_by=group["created_by"],
        members=members,
        created_at=group["created_at"]
    )

@api_router.post("/expenses", response_model=ExpenseWithDetails)
async def create_expense(expense_input: ExpenseCreate, current_user: dict = Depends(get_current_user)):
    group = await db.groups.find_one({"id": expense_input.group_id}, {"_id": 0})
    if not group:
        raise HTTPException(status_code=404, detail="Group not found")
    if current_user["id"] not in group["member_ids"]:
        raise HTTPException(status_code=403, detail="Not a member of this group")
    
    total_split = sum(s.amount for s in expense_input.splits)
    if total_split != expense_input.amount:
        raise HTTPException(status_code=400, detail="Split amounts must equal total amount")
    
    from uuid import uuid4
    expense_id = str(uuid4())
    expense_doc = {
        "id": expense_id,
        "group_id": expense_input.group_id,
        "description": expense_input.description,
        "amount": expense_input.amount,
        "paid_by": expense_input.paid_by,
        "splits": [s.model_dump() for s in expense_input.splits],
        "created_at": datetime.now(timezone.utc).isoformat()
    }
    await db.expenses.insert_one(expense_doc)
    
    paid_by_user = await db.users.find_one({"id": expense_input.paid_by}, {"_id": 0})
    splits_with_users = []
    for split in expense_input.splits:
        user = await db.users.find_one({"id": split.user_id}, {"_id": 0})
        if user:
            splits_with_users.append({
                "user": User(**user),
                "amount": split.amount
            })
    
    return ExpenseWithDetails(
        id=expense_id,
        group_id=expense_input.group_id,
        description=expense_input.description,
        amount=expense_input.amount,
        paid_by_user=User(**paid_by_user),
        splits=splits_with_users,
        created_at=expense_doc["created_at"]
    )

@api_router.get("/groups/{group_id}/expenses", response_model=List[ExpenseWithDetails])
async def get_expenses(group_id: str, current_user: dict = Depends(get_current_user)):
    group = await db.groups.find_one({"id": group_id}, {"_id": 0})
    if not group:
        raise HTTPException(status_code=404, detail="Group not found")
    if current_user["id"] not in group["member_ids"]:
        raise HTTPException(status_code=403, detail="Not a member of this group")
    
    expenses_cursor = db.expenses.find({"group_id": group_id}, {"_id": 0}).sort("created_at", -1)
    expenses = await expenses_cursor.to_list(1000)
    
    result = []
    for expense in expenses:
        paid_by_user = await db.users.find_one({"id": expense["paid_by"]}, {"_id": 0})
        splits_with_users = []
        for split in expense["splits"]:
            user = await db.users.find_one({"id": split["user_id"]}, {"_id": 0})
            if user:
                splits_with_users.append({
                    "user": User(**user),
                    "amount": split["amount"]
                })
        result.append(ExpenseWithDetails(
            id=expense["id"],
            group_id=expense["group_id"],
            description=expense["description"],
            amount=expense["amount"],
            paid_by_user=User(**paid_by_user),
            splits=splits_with_users,
            created_at=expense["created_at"]
        ))
    return result

@api_router.get("/groups/{group_id}/balances", response_model=BalanceResponse)
async def get_balances(group_id: str, current_user: dict = Depends(get_current_user)):
    group = await db.groups.find_one({"id": group_id}, {"_id": 0})
    if not group:
        raise HTTPException(status_code=404, detail="Group not found")
    if current_user["id"] not in group["member_ids"]:
        raise HTTPException(status_code=403, detail="Not a member of this group")
    
    balances = {mid: 0 for mid in group["member_ids"]}
    
    expenses_cursor = db.expenses.find({"group_id": group_id}, {"_id": 0})
    expenses = await expenses_cursor.to_list(10000)
    for expense in expenses:
        balances[expense["paid_by"]] += expense["amount"]
        for split in expense["splits"]:
            balances[split["user_id"]] -= split["amount"]
    
    settlements_cursor = db.settlements.find({"group_id": group_id}, {"_id": 0})
    settlements = await settlements_cursor.to_list(10000)
    for settlement in settlements:
        balances[settlement["from_user_id"]] += settlement["amount"]
        balances[settlement["to_user_id"]] -= settlement["amount"]
    
    balance_list = []
    for user_id, balance in balances.items():
        user = await db.users.find_one({"id": user_id}, {"_id": 0})
        if user:
            balance_list.append(Balance(user=User(**user), balance=balance))
    
    debtors = [(b.user, b.balance) for b in balance_list if b.balance < 0]
    creditors = [(b.user, b.balance) for b in balance_list if b.balance > 0]
    
    debtors.sort(key=lambda x: x[1])
    creditors.sort(key=lambda x: x[1], reverse=True)
    
    debt_edges = []
    i, j = 0, 0
    while i < len(debtors) and j < len(creditors):
        debtor, debt_amount = debtors[i]
        creditor, credit_amount = creditors[j]
        
        settle_amount = min(-debt_amount, credit_amount)
        debt_edges.append(DebtEdge(
            from_user=debtor,
            to_user=creditor,
            amount=settle_amount
        ))
        
        debtors[i] = (debtor, debt_amount + settle_amount)
        creditors[j] = (creditor, credit_amount - settle_amount)
        
        if debtors[i][1] == 0:
            i += 1
        if creditors[j][1] == 0:
            j += 1
    
    return BalanceResponse(balances=balance_list, debts=debt_edges)

@api_router.post("/settlements", response_model=SettlementWithDetails)
async def create_settlement(settlement_input: SettlementCreate, current_user: dict = Depends(get_current_user)):
    group = await db.groups.find_one({"id": settlement_input.group_id}, {"_id": 0})
    if not group:
        raise HTTPException(status_code=404, detail="Group not found")
    if current_user["id"] not in group["member_ids"]:
        raise HTTPException(status_code=403, detail="Not a member of this group")
    
    from uuid import uuid4
    settlement_id = str(uuid4())
    settlement_doc = {
        "id": settlement_id,
        "group_id": settlement_input.group_id,
        "from_user_id": settlement_input.from_user_id,
        "to_user_id": settlement_input.to_user_id,
        "amount": settlement_input.amount,
        "created_at": datetime.now(timezone.utc).isoformat()
    }
    await db.settlements.insert_one(settlement_doc)
    
    from_user = await db.users.find_one({"id": settlement_input.from_user_id}, {"_id": 0})
    to_user = await db.users.find_one({"id": settlement_input.to_user_id}, {"_id": 0})
    
    return SettlementWithDetails(
        id=settlement_id,
        group_id=settlement_input.group_id,
        from_user=User(**from_user),
        to_user=User(**to_user),
        amount=settlement_input.amount,
        created_at=settlement_doc["created_at"]
    )

@api_router.get("/groups/{group_id}/settlements", response_model=List[SettlementWithDetails])
async def get_settlements(group_id: str, current_user: dict = Depends(get_current_user)):
    group = await db.groups.find_one({"id": group_id}, {"_id": 0})
    if not group:
        raise HTTPException(status_code=404, detail="Group not found")
    if current_user["id"] not in group["member_ids"]:
        raise HTTPException(status_code=403, detail="Not a member of this group")
    
    settlements_cursor = db.settlements.find({"group_id": group_id}, {"_id": 0}).sort("created_at", -1)
    settlements = await settlements_cursor.to_list(1000)
    
    result = []
    for settlement in settlements:
        from_user = await db.users.find_one({"id": settlement["from_user_id"]}, {"_id": 0})
        to_user = await db.users.find_one({"id": settlement["to_user_id"]}, {"_id": 0})
        result.append(SettlementWithDetails(
            id=settlement["id"],
            group_id=settlement["group_id"],
            from_user=User(**from_user),
            to_user=User(**to_user),
            amount=settlement["amount"],
            created_at=settlement["created_at"]
        ))
    return result

app.include_router(api_router)

app.add_middleware(
    CORSMiddleware,
    allow_credentials=True,
    allow_origins=os.environ.get('CORS_ORIGINS', '*').split(','),
    allow_methods=["*"],
    allow_headers=["*"],
)

logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(name)s - %(levelname)s - %(message)s'
)
logger = logging.getLogger(__name__)

@app.on_event("shutdown")
async def shutdown_db_client():
    client.close()