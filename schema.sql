CREATE TABLE users (
    id INT PRIMARY KEY IDENTITY(1,1),
    name NVARCHAR(100),
    email NVARCHAR(100) UNIQUE,
    password NVARCHAR(MAX), -- For hashed password [cite: 62]
    role NVARCHAR(20),      -- Admin, Manager, or User [cite: 67]
    twofa_secret NVARCHAR(32)
);