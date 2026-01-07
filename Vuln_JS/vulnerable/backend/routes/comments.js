const express = require('express');
const router = express.Router();
const { authenticate, authorizeAdmin } = require('../middlewares/authMiddleware');

// Route pour lister les commentaires d'un article
router.get('/articles/:id/comments', async (req, res) => {
  const { id } = req.params;
  const sql = 'SELECT * FROM comments WHERE article_id = ?';
  console.log(sql);

  try {
    const [results] = await req.db.execute(sql, [id]);
    res.json(results);
  } catch (err) {
    console.error('Erreur lors de la récupération des commentaires :', err);
    res.status(500).json({ error: 'Erreur lors de la récupération des commentaires' });
  }
});

// Route pour récupérer un commentaire spécifique
router.get('/comments/:id', async (req, res) => {
  const { id } = req.params;
  const sql = 'SELECT * FROM comments WHERE id = ?';
  try {
    const [results] = await req.db.execute(sql, [id]);
    if (results.length === 0) {
      res.status(404).json({ error: 'Commentaire introuvable' });
    }
    res.json(results[0]);
  } catch (err) {
    console.error('Erreur lors de la récupération du commentaire :', err);
    res.status(500).json({ error: 'Erreur lors de la récupération du commentaire' });
  }
});

// Route pour ajouter un commentaire
router.post('/articles/:id/comments', authenticate, async (req, res) => {
  const { id } = req.params;
  const { content } = req.body;
  const user_id = req.user.id; // Use authenticated user's ID only
  
  const sql = 'INSERT INTO comments (user_id, article_id, content) VALUES (?, ?, ?)';
  try {
    const [results] = await req.db.execute(sql, [user_id, id, content]);
    const newComment = {
      id: results.insertId,
      content,
      user_id,
      article_id: id
    };
    res.status(201).json({ message: "Commentaire ajouté à l'article", comment: newComment });
  } catch (err) {
    console.error('Erreur lors de la création du commentaire :', err);
    res.status(500).json({ error: 'Erreur lors de la création du commentaire' });
  }
});

// Route pour supprimer un commentaire (admin seulement)
router.delete('/comments/:id', authenticate, async (req, res) => {
  const { id } = req.params;
  
  try {
    // Check if comment exists and get owner
    const [comments] = await req.db.execute('SELECT user_id FROM comments WHERE id = ?', [id]);
    if (comments.length === 0) {
      return res.status(404).json({ error: 'Commentaire introuvable' });
    }
    
    // Check authorization: user can delete own comments, admins can delete any
    if (req.user.role !== 'admin' && req.user.id !== comments[0].user_id) {
      return res.status(403).json({ error: 'Vous ne pouvez supprimer que vos propres commentaires' });
    }
    
    const sql = 'DELETE FROM comments WHERE id = ?';
    await req.db.execute(sql, [id]);
    res.json({ message: 'Commentaire supprimé avec succès' });
  } catch (err) {
    console.error('Erreur lors de la suppression du commentaire :', err);
    res.status(500).json({ error: 'Erreur lors de la suppression du commentaire' });
  }
});

module.exports = router;
