const express = require('express');
const mysql = require('mysql2/promise');
const cors = require('cors');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
require('dotenv').config();

const app = express();
app.use(cors());
app.use(express.json());

// Pool de conexão MySQL
const pool = mysql.createPool({
    host: process.env.DB_HOST,
    user: process.env.DB_USER,
    password: process.env.DB_PASSWORD,
    database: process.env.DB_NAME,
    waitForConnections: true,
    connectionLimit: 10,
    queueLimit: 0
});

// Middleware de autenticação
const authMiddleware = (req, res, next) => {
    const token = req.headers['authorization']?.split(' ')[1];
    if (!token) return res.status(401).json({ error: 'Token não fornecido' });
    
    jwt.verify(token, process.env.JWT_SECRET, (err, decoded) => {
        if (err) return res.status(403).json({ error: 'Token inválido' });
        req.userId = decoded.id;
        next();
    });
};

// ==================== ROTAS DE AUTENTICAÇÃO ====================

// Login
app.post('/api/login', async (req, res) => {
    const { email, senha } = req.body;
    try {
        const [rows] = await pool.execute('SELECT * FROM usuarios WHERE email = ?', [email]);
        if (rows.length === 0) return res.status(401).json({ error: 'Usuário não encontrado' });
        
        const user = rows[0];
        const isValid = await bcrypt.compare(senha, user.senha);
        if (!isValid) return res.status(401).json({ error: 'Senha incorreta' });
        
        const token = jwt.sign({ id: user.id, email: user.email }, process.env.JWT_SECRET, { expiresIn: '24h' });
        res.json({ token, user: { id: user.id, nome: user.nome, email: user.email } });
    } catch (error) {
        res.status(500).json({ error: error.message });
    }
});

// Registro
app.post('/api/register', async (req, res) => {
    const { nome, email, senha, telefone } = req.body;
    try {
        const hashedPassword = await bcrypt.hash(senha, 10);
        const [result] = await pool.execute(
            'INSERT INTO usuarios (nome, email, senha, telefone) VALUES (?, ?, ?, ?)',
            [nome, email, hashedPassword, telefone]
        );
        res.status(201).json({ id: result.insertId, message: 'Usuário criado com sucesso' });
    } catch (error) {
        res.status(500).json({ error: error.message });
    }
});

// ==================== ROTAS DE DADOS ====================

// Listar barbeiros
app.get('/api/barbeiros', async (req, res) => {
    try {
        const [rows] = await pool.execute('SELECT * FROM barbeiros WHERE ativo = TRUE');
        res.json(rows);
    } catch (error) {
        res.status(500).json({ error: error.message });
    }
});

// Listar serviços
app.get('/api/servicos', async (req, res) => {
    try {
        const [rows] = await pool.execute('SELECT * FROM servicos WHERE ativo = TRUE');
        res.json(rows);
    } catch (error) {
        res.status(500).json({ error: error.message });
    }
});

// Verificar horários disponíveis
app.get('/api/horarios-disponiveis', async (req, res) => {
    const { barbeiro_id, data } = req.query;
    try {
        // Buscar agendamentos existentes
        const [agendamentos] = await pool.execute(
            'SELECT data_hora, servico_id FROM agendamentos WHERE barbeiro_id = ? AND DATE(data_hora) = ? AND status != "cancelado"',
            [barbeiro_id, data]
        );
        
        // Lógica simples: horários de 9h às 18h, de 30 em 30 min
        const horarios = [];
        for (let hora = 9; hora < 18; hora++) {
            for (let minuto of [0, 30]) {
                const horario = `${hora.toString().padStart(2, '0')}:${minuto.toString().padStart(2, '0')}`;
                const dataHora = new Date(`${data}T${horario}:00`);
                
                // Verificar se horário está ocupado
                const ocupado = agendamentos.some(ag => {
                    const agHora = new Date(ag.data_hora);
                    return agHora.getTime() === dataHora.getTime();
                });
                
                if (!ocupado) horarios.push(horario);
            }
        }
        res.json(horarios);
    } catch (error) {
        res.status(500).json({ error: error.message });
    }
});

// Criar agendamento
app.post('/api/agendamentos', authMiddleware, async (req, res) => {
    const { barbeiro_id, servico_id, data_hora, forma_pagamento } = req.body;
    try {
        const [result] = await pool.execute(
            'INSERT INTO agendamentos (usuario_id, barbeiro_id, servico_id, data_hora, forma_pagamento) VALUES (?, ?, ?, ?, ?)',
            [req.userId, barbeiro_id, servico_id, data_hora, forma_pagamento]
        );
        res.status(201).json({ id: result.insertId, message: 'Agendamento criado' });
    } catch (error) {
        res.status(500).json({ error: error.message });
    }
});

// Listar meus agendamentos
app.get('/api/meus-agendamentos', authMiddleware, async (req, res) => {
    try {
        const [rows] = await pool.execute(`
            SELECT a.*, b.nome as barbeiro_nome, s.nome as servico_nome, s.preco 
            FROM agendamentos a
            JOIN barbeiros b ON a.barbeiro_id = b.id
            JOIN servicos s ON a.servico_id = s.id
            WHERE a.usuario_id = ?
            ORDER BY a.data_hora DESC
        `, [req.userId]);
        res.json(rows);
    } catch (error) {
        res.status(500).json({ error: error.message });
    }
});

const PORT = process.env.PORT || 5000;
app.listen(PORT, () => console.log(`Servidor rodando na porta ${PORT}`));