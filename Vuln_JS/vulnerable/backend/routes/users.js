const express = require('express');
const router = express.Router();
const { authenticate, authorizeAdmin } = require('../middlewares/authMiddleware');

// Route pour lister les utilisateurs
router.get('/', async (req, res) => {
  const sql = 'SELECT id, username, email, role, created_at FROM users';
  try {
    const [results] = await req.db.execute(sql);
    res.json(results);
  } catch (err) {
    console.error('Erreur lors de la récupération des utilisateurs :', err);
    res.status(500).json({ error: 'Erreur lors de la récupération des utilisateurs' });
  }
});

// Route pour récupérer un utilisateur spécifique
router.get('/:id', async (req, res) => {
  const { id } = req.params;
  const sql = 'SELECT id, username, email, role, created_at FROM users WHERE id = ?';
  try {
    const [results] = await req.db.execute(sql, [id]);
    if (results.length === 0) {
      return res.status(404).json({ error: 'Utilisateur introuvable' });
    }
    res.json(results[0]);
  } catch (err) {
    console.error('Erreur lors de la récupération de l\'utilisateur :', err);
    res.status(500).json({ error: 'Erreur lors de la récupération de l\'utilisateur' });
  }
});

// Route pour supprimer un utilisateur
router.delete('/:id', authenticate, authorizeAdmin, async (req, res) => {
  const { id } = req.params;
  
  // Prevent self-deletion
  if (req.user.id === parseInt(id)) {
    return res.status(400).json({ error: 'Vous ne pouvez pas supprimer votre propre compte' });
  }
  
  const sql = 'DELETE FROM users WHERE id = ?';
  try {
    const [result] = await req.db.execute(sql, [id]);
    if (result.affectedRows === 0) {
      return res.status(404).json({ error: 'Utilisateur introuvable' });
    }
    res.json({ message: 'Utilisateur supprimé avec succès' });
  } catch (err) {
    console.error('Erreur lors de la suppression de l\'utilisateur :', err);
    res.status(500).json({ error: 'Erreur lors de la suppression de l\'utilisateur' });
  }
});

// Route pour modifier un utilisateur
router.put('/:id', authenticate, async (req, res) => {
  const { id } = req.params;
  const { username, email, password, role } = req.body;
  
  // Check if user is modifying their own account or is admin
  if (req.user.id !== parseInt(id) && req.user.role !== 'admin') {
    return res.status(403).json({ error: 'Accès interdit' });
  }
  
  // Only admins can change roles
  if (role && role !== req.user.role && req.user.role !== 'admin') {
    return res.status(403).json({ error: 'Seuls les administrateurs peuvent modifier les rôles' });
  }
  
  try {
    // Hash password if provided
    const bcrypt = require('bcrypt');
    let hashedPassword = null;
    if (password) {
      hashedPassword = await bcrypt.hash(password, 10);
    }
    
    // Build update query based on provided fields
    let sql, params;
    if (hashedPassword) {
      sql = 'UPDATE users SET username = ?, email = ?, password = ?, role = ? WHERE id = ?';
      params = [username, email, hashedPassword, role || req.user.role, id];
    } else {
      sql = 'UPDATE users SET username = ?, email = ?, role = ? WHERE id = ?';
      params = [username, email, role || req.user.role, id];
    }
    
    const [result] = await req.db.execute(sql, params);
    if (result.affectedRows === 0) {
      return res.status(404).json({ error: 'Utilisateur introuvable' });
    }
    
    res.json({ message: 'Utilisateur modifié avec succès' });
  } catch (err) {
    console.error('Erreur lors de la modification de l\'utilisateur :', err);
    res.status(500).json({ error: 'Erreur lors de la modification de l\'utilisateur' });
  }
});

module.exports = router;
