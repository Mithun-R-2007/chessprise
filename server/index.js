require('dotenv').config()
const express = require('express')
const cors = require('cors')
const crypto = require('crypto')
const { createClient } = require('@supabase/supabase-js')
const bcrypt = require('bcrypt')
const axios = require('axios')
const jwt = require('jsonwebtoken')
const Razorpay = require('razorpay')

const razorpay = new Razorpay({
  key_id: process.env.RAZORPAY_KEY_ID,
  key_secret: process.env.RAZORPAY_KEY_SECRET
})

const app = express()
app.use(cors())
app.use(express.json())

const supabase = createClient(process.env.SUPABASE_URL, process.env.SUPABASE_KEY)

function verifyToken(req, res, next) {
  const authHeader = req.headers['authorization']
  
  if (!authHeader) {
    return res.status(401).json({ error: "No token provided" })
  }

  const token = authHeader.split(' ')[1] // expects "Bearer <token>"

  jwt.verify(token, process.env.JWT_SECRET, (err, decoded) => {
    if (err) {
      return res.status(403).json({ error: "Invalid or expired token" })
    }
    req.user = decoded
    next()
  })
}
app.get('/', (req, res) => {
  res.send('ChessPrize backend is running')
})

async function verifyAdmin(req, res, next) {
  const { data: user, error } = await supabase
    .from('users')
    .select('is_admin')
    .eq('id', req.user.id)
    .single()

  if (error || !user || !user.is_admin) {
    return res.status(403).json({ error: "Admin access required" })
  }

  next()
}
// GET all tournaments — now pulled from Supabase instead of hardcoded
app.get('/api/tournaments', async (req, res) => {
  const { data, error } = await supabase
    .from('tournaments')
    .select('*')

  if (error) {
    return res.status(500).json({ error: error.message })
  }

  res.json(data)
})

// GET a single tournament by id — also from Supabase
app.get('/api/tournaments/:id', async (req, res) => {
  const { data, error } = await supabase
    .from('tournaments')
    .select('*')
    .eq('id', req.params.id)
    .single()

  if (error) {
    return res.status(404).json({ error: "Tournament not found" })
  }

  res.json(data)
})

// POST a new registration (still in-memory for now)
app.post('/api/register', verifyToken, async (req, res) => {
  const { name, username, upiId, tournamentId, order_id, payment_id, signature } = req.body

  if (!name || !username || !upiId || !tournamentId || !order_id || !payment_id || !signature) {
    return res.status(400).json({ error: "Missing required fields" })
  }

  // Step 1 — Verify payment first
  const generatedSignature = crypto
    .createHmac('sha256', process.env.RAZORPAY_KEY_SECRET)
    .update(order_id + '|' + payment_id)
    .digest('hex')

  if (generatedSignature !== signature) {
    return res.status(400).json({ error: "Payment verification failed" })
  }

  // Step 2 — Check tournament exists and has space
  const { data: tournament, error: tournamentError } = await supabase
    .from('tournaments')
    .select('*')
    .eq('id', parseInt(tournamentId))
    .single()

  if (tournamentError || !tournament) {
    return res.status(404).json({ error: "Tournament not found" })
  }

  if (tournament.registered >= tournament.players) {
    return res.status(400).json({ error: "Tournament is full" })
  }

  // Step 3 — Check for duplicate registration
  const { data: existing } = await supabase
    .from('registrations')
    .select('*')
    .eq('tournament_id', tournamentId)
    .eq('username', username)

  if (existing && existing.length > 0) {
    return res.status(400).json({ error: "Already registered for this tournament" })
  }

  // Step 4 — Save registration
  const { data, error } = await supabase
    .from('registrations')
    .insert([{ name, username, upi_id: upiId, tournament_id: tournamentId }])
    .select()

  if (error) {
    return res.status(500).json({ error: error.message })
  }

  // Step 5 — Increment registered count
  await supabase
    .from('tournaments')
    .update({ registered: tournament.registered + 1 })
    .eq('id', tournamentId)

  res.status(201).json({ message: "Registration successful", registration: data[0] })
})

app.get('/api/registrations/:tournamentId', async (req, res) => {
  const { data, error } = await supabase
    .from('registrations')
    .select('*')
    .eq('tournament_id', req.params.tournamentId)

  if (error) {
    return res.status(500).json({ error: error.message })
  }

  res.json(data)
})
app.delete('/api/register/:id', async (req, res) => {
  const { error } = await supabase
    .from('registrations')
    .delete()
    .eq('id', req.params.id)

  if (error) {
    return res.status(500).json({ error: error.message })
  }

  res.json({ message: "Registration cancelled" })
})

// SIGNUP
app.post('/api/signup', async (req, res) => {
  const { name, email, password, username } = req.body

  if (!name || !email || !password || !username) {
    return res.status(400).json({ error: "Missing required fields" })
  }

  // Check if email already exists
  const { data: existing } = await supabase
    .from('users')
    .select('*')
    .eq('email', email)

  if (existing && existing.length > 0) {
    return res.status(400).json({ error: "Email already registered" })
  }

  // Hash the password before storing
  const hashedPassword = await bcrypt.hash(password, 10)

  const { data, error } = await supabase
    .from('users')
    .insert([{ name, email, password: hashedPassword, username }])
    .select()

  if (error) {
    return res.status(500).json({ error: error.message })
  }

  res.status(201).json({ message: "Signup successful", user: { id: data[0].id, name, email, username } })
})

// LOGIN
app.post('/api/login', async (req, res) => {
  const { email, password } = req.body

  if (!email || !password) {
    return res.status(400).json({ error: "Email and password required" })
  }

  const { data: user, error } = await supabase
    .from('users')
    .select('*')
    .eq('email', email)
    .single()

  if (error || !user) {
    return res.status(400).json({ error: "Invalid email or password" })
  }

  const isMatch = await bcrypt.compare(password, user.password)

  if (!isMatch) {
    return res.status(400).json({ error: "Invalid email or password" })
  }

  const token = jwt.sign({ id: user.id, email: user.email }, process.env.JWT_SECRET, { expiresIn: '7d' })

  res.json({ message: "Login successful", token, user: { id: user.id, name: user.name, email: user.email, username: user.username } })
})
app.post('/api/tournaments', verifyToken, verifyAdmin, async (req, res) => {
  const { name, prize, entry, players, format, date } = req.body

  if (!name || !prize || !entry || !players) {
    return res.status(400).json({ error: "Missing required fields" })
  }

  const { data, error } = await supabase
    .from('tournaments')
    .insert([{ name, prize, entry, players, registered: 0, format, date }])
    .select()

  if (error) {
    return res.status(500).json({ error: error.message })
  }

  res.status(201).json({ message: "Tournament created", tournament: data[0] })
})

// UPDATE a tournament (admin only)
app.put('/api/tournaments/:id', verifyToken, verifyAdmin, async (req, res) => {
  const { name, prize, entry, players, format, date } = req.body

  const { data, error } = await supabase
    .from('tournaments')
    .update({ name, prize, entry, players, format, date })
    .eq('id', req.params.id)
    .select()

  if (error) {
    return res.status(500).json({ error: error.message })
  }

  res.json({ message: "Tournament updated", tournament: data[0] })
})

// DELETE a tournament (admin only)
app.delete('/api/tournaments/:id', verifyToken, verifyAdmin, async (req, res) => {
  const { error } = await supabase
    .from('tournaments')
    .delete()
    .eq('id', req.params.id)

  if (error) {
    return res.status(500).json({ error: error.message })
  }

  res.json({ message: "Tournament deleted" })
})
app.post('/api/create-order', verifyToken, async (req, res) => {
  const { amount } = req.body

  if (!amount) {
    return res.status(400).json({ error: "Amount is required" })
  }

  try {
    const order = await razorpay.orders.create({
      amount: amount * 100, // Razorpay works in paise, so multiply by 100
      currency: "INR",
      receipt: "receipt_" + Date.now()
    })

    res.json(order)
  } catch (error) {
    res.status(500).json({ error: error.message })
  }
})

app.post('/api/verify-payment', verifyToken, async (req, res) => {
  const { order_id, payment_id, signature } = req.body

  const generatedSignature = crypto
    .createHmac('sha256', process.env.RAZORPAY_KEY_SECRET)
    .update(order_id + '|' + payment_id)
    .digest('hex')

  if (generatedSignature === signature) {
    res.json({ message: "Payment verified successfully", verified: true })
  } else {
    res.status(400).json({ message: "Payment verification failed", verified: false })
  }
})
app.get('/api/me', verifyToken, async (req, res) => {
  const { data: user, error } = await supabase
    .from('users')
    .select('id, name, email, username, is_admin')
    .eq('id', req.user.id)
    .single()

  if (error || !user) {
    return res.status(404).json({ error: "User not found" })
  }

  const { data: registrations } = await supabase
    .from('registrations')
    .select('*')
    .eq('username', user.username)

  res.json({ user, registrations })
})
app.get('/api/tournaments/:id/standings', async (req, res) => {
  const { data: tournament, error } = await supabase
    .from('tournaments')
    .select('*')
    .eq('id', req.params.id)
    .single()

  if (error || !tournament) {
    return res.status(404).json({ error: "Tournament not found" })
  }

  if (!tournament.lichess_id) {
    return res.status(400).json({ error: "No Lichess tournament linked" })
  }

  try {
    const response = await axios.get(
      `https://lichess.org/api/tournament/${tournament.lichess_id}`,
      { headers: { Accept: 'application/json' } }
    )

    const data = response.data
 const players = data.standing?.players || []

res.json({
  tournament: tournament.name,
  lichess_tournament: data.fullName,
  status: data.status,
  nextRound: data.nextRound || null,
  standings: players.map(player => ({
    rank: player.rank,
    username: player.name,
    rating: player.rating,
    score: player.score,
    isWithdrawn: player.withdraw || false,
    onFire: player.sheet?.fire || false
  }))
})
  } catch (err) {
    res.status(500).json({ error: "Failed to fetch from Lichess" })
  }
})
app.get('/api/tournaments/:id/results', async (req, res) => {
  const { data: tournament, error } = await supabase
    .from('tournaments')
    .select('*')
    .eq('id', req.params.id)
    .single()

  if (error || !tournament) {
    return res.status(404).json({ error: "Tournament not found" })
  }

  if (!tournament.lichess_id) {
    return res.status(400).json({ error: "No Lichess tournament linked" })
  }

  try {
    const response = await axios.get(
      `https://lichess.org/api/tournament/${tournament.lichess_id}/results`,
      { headers: { Accept: 'application/x-ndjson' } }
    )

    // Lichess returns newline-delimited JSON, so we need to parse each line
    const results = response.data
      .split('\n')
      .filter(line => line.trim())
      .map(line => JSON.parse(line))
      .map(player => ({
        rank: player.rank,
        username: player.username,
        rating: player.rating,
        score: player.score,
        gamesPlayed: player.nb?.game || 0,
        wins: player.nb?.win || 0,
        draws: player.nb?.draw || 0,
        losses: player.nb?.loss || 0
      }))

    res.json({ tournament: tournament.name, results })
  } catch (err) {
    res.status(500).json({ error: "Failed to fetch results from Lichess" })
  }
})
const PORT = 5000
app.listen(PORT, () => console.log(`Server running on port ${PORT}`))