require('dotenv').config();
const { PrismaClient } = require('@prisma/client');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
const crypto = require('crypto');
const nodemailer = require('nodemailer');

const prisma = new PrismaClient();

const transporter = nodemailer.createTransport({
  service: 'gmail',
  auth: {
    user: process.env.EMAIL_USER,
    pass: process.env.EMAIL_PASS,
  },
});

const generateToken = (id, role) => {
  return jwt.sign({ id, role }, process.env.JWT_SECRET, { expiresIn: '30d' });
};

// --- LOGIQUE AUTHENTIFICATION ---

const registerUser = async (req, res) => {
  const { fullName, email, password, role, company } = req.body;
  try {
    const userExists = await prisma.user.findUnique({ where: { email } });
    if (userExists) return res.status(400).json({ message: 'Cet utilisateur existe déjà' });
    const salt = await bcrypt.genSalt(10);
    const hashedPassword = await bcrypt.hash(password, salt);
    const user = await prisma.user.create({
      data: { fullName, email, password: hashedPassword, role: role?.toUpperCase() || 'CLIENT', company },
    });
    res.status(201).json({ id: user.id, fullName: user.fullName, email: user.email, role: user.role, token: generateToken(user.id, user.role) });
  } catch (error) { res.status(500).json({ message: 'Erreur serveur' }); }
};

const loginUser = async (req, res) => {
  const { email, password } = req.body;
  try {
    const user = await prisma.user.findUnique({ where: { email } });
    if (user && (await bcrypt.compare(password, user.password))) {
      res.json({ id: user.id, fullName: user.fullName, email: user.email, role: user.role, token: generateToken(user.id, user.role) });
    } else { res.status(401).json({ message: 'Email ou mot de passe invalide' }); }
  } catch (error) { res.status(500).json({ message: 'Erreur serveur' }); }
};

const getMe = async (req, res) => {
  try {
    const user = await prisma.user.findUnique({ where: { id: req.user.id } });
    res.json(user);
  } catch (error) { res.status(500).json({ message: 'Erreur serveur' }); }
};

// --- LOGIQUE DOUBLE AUTHENTIFICATION ---

const forgotPassword = async (req, res) => {
  const { email } = req.body;
  try {
    if (!email) return res.status(400).json({ message: "Email requis" });
    const user = await prisma.user.findUnique({ where: { email } });
    if (!user) return res.status(404).json({ message: "Utilisateur non trouvé" });

    const verificationCode = crypto.randomInt(100000, 999999).toString();
    const expiry = new Date(Date.now() + 15 * 60 * 1000);

    await prisma.user.update({
      where: { email },
      data: { resetCode: verificationCode, resetCodeExpires: expiry }
    });

    const mailOptions = {
      from: process.env.EMAIL_USER,
      to: email,
      subject: 'Code de sécurité - Nexcore Hub',
      text: `Votre code de vérification est : ${verificationCode}`,
    };

    await transporter.sendMail(mailOptions);
    res.status(200).json({ message: "Le code a été envoyé par mail." });
  } catch (error) {
    console.error("Détail Erreur Forgot:", error);
    res.status(500).json({ message: "Erreur lors de l'envoi du code" });
  }
};

const verifyResetCode = async (req, res) => {
  const { email, code } = req.body;
  try {
    if (!email || !code) return res.status(400).json({ message: "Email et code requis" });
    const user = await prisma.user.findUnique({ where: { email } });

    if (!user || user.resetCode !== code || new Date() > user.resetCodeExpires) {
      return res.status(400).json({ message: "Code invalide ou expiré" });
    }
    res.status(200).json({ message: "Code validé" });
  } catch (error) { res.status(500).json({ message: "Erreur serveur" }); }
};

const resetPassword = async (req, res) => {
  const { email, code, password, newPassword } = req.body;
  const finalPassword = password || newPassword;

  try {
    // Vérification des champs obligatoires pour éviter le crash
    if (!email || !code || !finalPassword) {
      return res.status(400).json({ message: "Données manquantes (email, code ou mdp)" });
    }

    const user = await prisma.user.findUnique({ where: { email } });

    // Vérification de sécurité avec le code stocké en BDD
    if (!user || user.resetCode !== code) {
      return res.status(401).json({ message: "Code de vérification incorrect" });
    }

    if (new Date() > user.resetCodeExpires) {
      return res.status(401).json({ message: "Le code a expiré, veuillez en redemander un" });
    }

    const salt = await bcrypt.genSalt(10);
    const hashedPassword = await bcrypt.hash(finalPassword, salt);

    await prisma.user.update({
      where: { email },
      data: {
        password: hashedPassword,
        resetCode: null, // On efface le code pour qu'il ne serve qu'une fois
        resetCodeExpires: null
      }
    });

    res.status(200).json({ message: "Mot de passe mis à jour avec succès !" });
  } catch (error) {
    console.error("Détail Erreur Reset:", error); // Pour voir pourquoi ça tombe dans le catch
    res.status(500).json({ message: "Erreur lors de la réinitialisation" });
  }
};

module.exports = { registerUser, loginUser, getMe, forgotPassword, verifyResetCode, resetPassword };