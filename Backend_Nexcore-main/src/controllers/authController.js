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

const registerUser = async (req, res) => {
  const { fullName, email, password, role, company } = req.body;

  try {
    const userExists = await prisma.user.findUnique({ where: { email } });
    if (userExists) {
      return res.status(400).json({ message: 'Cet utilisateur existe déjà' });
    }

    const salt = await bcrypt.genSalt(10);
    const hashedPassword = await bcrypt.hash(password, salt);

    const user = await prisma.user.create({
      data: {
        fullName,
        email,
        password: hashedPassword,
        role: role?.toUpperCase() || 'CLIENT',
        company: company || null,
      },
    });

    return res.status(201).json({
      id: user.id,
      fullName: user.fullName,
      email: user.email,
      role: user.role,
      token: generateToken(user.id, user.role),
    });
  } catch (error) {
    console.error('registerUser error:', error);
    return res.status(500).json({ message: 'Erreur serveur' });
  }
};

const loginUser = async (req, res) => {
  const { email, password } = req.body;

  try {
    const user = await prisma.user.findUnique({ where: { email } });

    if (!user) {
      return res.status(401).json({ message: 'Email ou mot de passe invalide' });
    }

    const isMatch = await bcrypt.compare(password, user.password);
    if (!isMatch) {
      return res.status(401).json({ message: 'Email ou mot de passe invalide' });
    }

    return res.json({
      id: user.id,
      fullName: user.fullName,
      email: user.email,
      role: user.role,
      token: generateToken(user.id, user.role),
    });
  } catch (error) {
    console.error('loginUser error:', error);
    return res.status(500).json({ message: 'Erreur serveur' });
  }
};

const getMe = async (req, res) => {
  try {
    const user = await prisma.user.findUnique({ where: { id: req.user.id } });

    if (!user) {
      return res.status(404).json({ message: 'Utilisateur non trouvé' });
    }

    return res.json(user);
  } catch (error) {
    console.error('getMe error:', error);
    return res.status(500).json({ message: 'Erreur serveur' });
  }
};

const forgotPassword = async (req, res) => {
  const { email } = req.body;

  try {
    if (!email) {
      return res.status(400).json({ message: 'Email requis' });
    }

    const user = await prisma.user.findUnique({ where: { email } });

    if (!user) {
      return res.status(404).json({ message: 'Utilisateur non trouvé' });
    }

    const verificationCode = crypto.randomInt(100000, 999999).toString();
    const expiresAt = new Date(Date.now() + 10 * 60 * 1000);

    await prisma.user.update({
      where: { email },
      data: {
        resetCode: verificationCode,
        resetCodeExpiresAt: expiresAt,
      },
    });

    const mailOptions = {
      from: process.env.EMAIL_USER,
      to: email,
      subject: 'Code de sécurité - Nexcore Hub',
      text: `Votre code de vérification est : ${verificationCode}`,
    };

    try {
      await transporter.sendMail(mailOptions);
      console.log(`[SUCCESS] Code envoyé à ${email}`);
      return res.status(200).json({ message: 'Le code a été envoyé par mail.' });
    } catch (mailError) {
      console.error("===== ERREUR D'ENVOI MAIL =====");
      console.error('Détail:', mailError.message);
      console.log('CODE DE SECOURS (TERMINAL):', verificationCode);
      console.error('===============================');
      return res.status(200).json({
        message: 'Le service mail est indisponible, mais le code a été généré (check terminal).',
      });
    }
  } catch (error) {
    console.error('forgotPassword error:', error);
    return res.status(500).json({ message: 'Erreur serveur lors de la demande de code' });
  }
};

const verifyResetCode = async (req, res) => {
  const { email, code } = req.body;

  try {
    if (!email || !code) {
      return res.status(400).json({ message: 'Email et code requis' });
    }

    const user = await prisma.user.findUnique({ where: { email } });

    if (!user) {
      return res.status(404).json({ message: 'Utilisateur non trouvé' });
    }

    if (!user.resetCode || !user.resetCodeExpiresAt) {
      return res.status(400).json({ message: 'Aucun code actif' });
    }

    if (user.resetCode !== code) {
      return res.status(400).json({ message: 'Code invalide' });
    }

    if (new Date(user.resetCodeExpiresAt) < new Date()) {
      return res.status(400).json({ message: 'Code expiré' });
    }

    return res.status(200).json({ message: 'Code validé' });
  } catch (error) {
    console.error('verifyResetCode error:', error);
    return res.status(500).json({ message: 'Erreur serveur' });
  }
};

const resetPassword = async (req, res) => {
  const { email, password, newPassword } = req.body;
  const finalPassword = password || newPassword;

  try {
    if (!email || !finalPassword) {
      return res.status(400).json({ message: 'Données manquantes : email ou mot de passe' });
    }

    const user = await prisma.user.findUnique({ where: { email } });

    if (!user) {
      return res.status(404).json({ message: 'Utilisateur non trouvé' });
    }

    const salt = await bcrypt.genSalt(10);
    const hashedPassword = await bcrypt.hash(finalPassword, salt);

    await prisma.user.update({
      where: { email },
      data: {
        password: hashedPassword,
        resetCode: null,
        resetCodeExpiresAt: null,
        role: user.role,
      },
    });

    return res.status(200).json({ message: 'Mot de passe mis à jour avec succès !' });
  } catch (error) {
    console.error('resetPassword error:', error);
    return res.status(500).json({ message: 'Erreur lors de la réinitialisation' });
  }
};

module.exports = {
  registerUser,
  loginUser,
  getMe,
  forgotPassword,
  verifyResetCode,
  resetPassword,
};