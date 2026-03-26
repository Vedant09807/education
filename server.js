/**
 * EduGuard AI - Backend Server
 * Architecture: Node.js, Express, MongoDB, Mongoose, JWT
 * Features: Auth, Live Attendance, Coursework, Risk Engine, Complaints, Auto-Seeding
 */

const express = require('express');
const mongoose = require('mongoose');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
const cors = require('cors');
require('dotenv').config();

const app = express();
app.use(express.json());
app.use(cors());

// ==========================================
// 1. CONFIGURATION & DATABASE
// ==========================================
const PORT = process.env.PORT || 5000;
const JWT_SECRET = process.env.JWT_SECRET || 'eduguard_super_secret_key_2026';
const MONGO_URI = process.env.MONGO_URI || 'mongodb://localhost:27017/eduguard'; // Replace with Atlas URI in .env
const GEMINI_API_KEY = process.env.GEMINI_API_KEY;

mongoose.connect(MONGO_URI, { useNewUrlParser: true, useUnifiedTopology: true })
    .then(async () => {
        console.log('✅ MongoDB Connected Successfully');
        await seedDatabase(); // Auto-seed the 3 specific students on startup
    })
    .catch(err => console.error('❌ MongoDB Connection Error:', err));


// ==========================================
// 2. MONGOOSE MODELS
// ==========================================

const userSchema = new mongoose.Schema({
    name: { type: String, required: true },
    email: { type: String, required: true, unique: true },
    password: { type: String, required: true },
    role: { type: String, enum: ['student', 'faculty', 'hod', 'guardian'], required: true },
    referenceId: { type: mongoose.Schema.Types.ObjectId } // Links to Student/Faculty/Guardian profile
}, { timestamps: true });

const studentSchema = new mongoose.Schema({
    userId: { type: mongoose.Schema.Types.ObjectId, ref: 'User' },
    rollNo: { type: String, required: true, unique: true },
    section: { type: String, required: true },
    facultyMentorId: { type: mongoose.Schema.Types.ObjectId, ref: 'User' },
    guardianId: { type: mongoose.Schema.Types.ObjectId, ref: 'User' }
});

const attendanceSessionSchema = new mongoose.Schema({
    facultyId: { type: mongoose.Schema.Types.ObjectId, ref: 'User', required: true },
    subject: { type: String, required: true },
    section: { type: String, required: true },
    token: { type: String, required: true }, // 6-digit code or QR payload
    isActive: { type: Boolean, default: true },
    expiresAt: { type: Date, required: true }
}, { timestamps: true });

const attendanceRecordSchema = new mongoose.Schema({
    sessionId: { type: mongoose.Schema.Types.ObjectId, ref: 'AttendanceSession', required: true },
    studentId: { type: mongoose.Schema.Types.ObjectId, ref: 'User', required: true },
    status: { type: String, enum: ['Present', 'Late', 'Absent'], default: 'Present' }
}, { timestamps: true });

const markRecordSchema = new mongoose.Schema({
    studentId: { type: mongoose.Schema.Types.ObjectId, ref: 'User', required: true },
    facultyId: { type: mongoose.Schema.Types.ObjectId, ref: 'User' },
    subject: { type: String, required: true },
    examType: { type: String, required: true }, // e.g., Midterm, Final, Quiz
    score: { type: Number, required: true },
    maxScore: { type: Number, required: true }
}, { timestamps: true });

const assignmentSchema = new mongoose.Schema({
    facultyId: { type: mongoose.Schema.Types.ObjectId, ref: 'User', required: true },
    subject: { type: String, required: true },
    title: { type: String, required: true },
    section: { type: String, required: true },
    dueDate: { type: Date, required: true }
}, { timestamps: true });

const submissionSchema = new mongoose.Schema({
    assignmentId: { type: mongoose.Schema.Types.ObjectId, ref: 'Assignment', required: true },
    studentId: { type: mongoose.Schema.Types.ObjectId, ref: 'User', required: true },
    status: { type: String, enum: ['Submitted', 'Late'], default: 'Submitted' }
}, { timestamps: true });

const complaintSchema = new mongoose.Schema({
    facultyId: { type: mongoose.Schema.Types.ObjectId, ref: 'User', required: true },
    studentId: { type: mongoose.Schema.Types.ObjectId, ref: 'User', required: true },
    category: { type: String, required: true },
    description: { type: String, required: true },
    status: { type: String, enum: ['Escalated', 'Resolved', 'Draft'], default: 'Escalated' }
}, { timestamps: true });

// Register Models
const User = mongoose.model('User', userSchema);
const Student = mongoose.model('Student', studentSchema);
const AttendanceSession = mongoose.model('AttendanceSession', attendanceSessionSchema);
const AttendanceRecord = mongoose.model('AttendanceRecord', attendanceRecordSchema);
const MarkRecord = mongoose.model('MarkRecord', markRecordSchema);
const Assignment = mongoose.model('Assignment', assignmentSchema);
const Submission = mongoose.model('Submission', submissionSchema);
const Complaint = mongoose.model('Complaint', complaintSchema);


// ==========================================
// 3. MIDDLEWARE
// ==========================================

const authMiddleware = async (req, res, next) => {
    try {
        const token = req.header('Authorization')?.replace('Bearer ', '');
        if (!token) return res.status(401).json({ error: 'Authentication required' });
        
        const decoded = jwt.verify(token, JWT_SECRET);
        req.user = await User.findById(decoded.id).select('-password');
        if (!req.user) throw new Error();
        next();
    } catch (err) {
        res.status(401).json({ error: 'Invalid or expired token' });
    }
};

const roleMiddleware = (roles) => {
    return (req, res, next) => {
        if (!roles.includes(req.user.role)) {
            return res.status(403).json({ error: 'Access denied: Insufficient permissions' });
        }
        next();
    };
};


// ==========================================
// 4. RISK ANALYSIS ENGINE UTILITY
// ==========================================

async function computeStudentRisk(studentId) {
    try {
        // 1. Fetch all academic data
        const attendanceCount = await AttendanceRecord.countDocuments({ studentId, status: { $in: ['Present', 'Late'] } });
        // (Mocking total sessions to 40 for calculation)
        const totalSessions = 40; 
        const attPercentage = Math.round((attendanceCount / totalSessions) * 100);

        const marks = await MarkRecord.find({ studentId });
        let totalScore = 0, totalMax = 0;
        marks.forEach(m => { totalScore += m.score; totalMax += m.maxScore; });
        const marksPercentage = totalMax > 0 ? Math.round((totalScore / totalMax) * 100) : 100;

        const submissions = await Submission.find({ studentId });
        const subIds = submissions.map(s => s.assignmentId.toString());
        // Find assignments meant for this student's section
        const studentProfile = await Student.findOne({ userId: studentId });
        const assignments = await Assignment.find({ section: studentProfile?.section });
        
        let pendingCount = 0;
        assignments.forEach(a => {
            if (!subIds.includes(a._id.toString()) && new Date() > new Date(a.dueDate)) {
                pendingCount++;
            }
        });

        // Compute Engagement Level based on pending tasks & attendance
        let engagementLevel = 'Medium';
        if (pendingCount === 0 && attPercentage >= 80) engagementLevel = 'High';
        else if (pendingCount > 1 || attPercentage < 60) engagementLevel = 'Low';

        // 2. Compute Risk Score (0 = Safe, 100 = Critical Risk)
        let riskScore = 0;
        let reasons = [];
        let suggestedAction = "Maintain current momentum.";

        if (attPercentage < 60) { riskScore += 40; reasons.push("Severely low attendance (<60%)"); }
        else if (attPercentage < 75) { riskScore += 20; reasons.push("Attendance below college threshold (75%)"); }

        if (marksPercentage < 50) { riskScore += 35; reasons.push("Failing grade average (<50%)"); }
        else if (marksPercentage < 65) { riskScore += 15; reasons.push("Below average marks"); }

        if (pendingCount > 0) {
            riskScore += Math.min(pendingCount * 10, 25);
            reasons.push(`${pendingCount} major pending assignments`);
        }

        riskScore = Math.min(100, Math.max(0, riskScore));

        // 3. Determine Level and Actions
        let level = 'Low';
        if (riskScore >= 75) {
            level = 'Critical';
            suggestedAction = "Schedule immediate Guardian meeting and assign dedicated HOD monitoring.";
        } else if (riskScore >= 50) {
            level = 'High';
            suggestedAction = "Faculty 1-on-1 counseling required. Implement weekly check-ins.";
        } else if (riskScore >= 30) {
            level = 'Medium';
            suggestedAction = "Send automated reminder for attendance/assignments.";
        }

        // Return EXACT requested data format
        return { 
            studentId, 
            riskScore, 
            level, 
            attPercentage, 
            marksPercentage, 
            pendingCount, 
            engagementLevel,
            reasons, 
            suggestedAction 
        };

    } catch (err) {
        console.error('Risk Engine Error:', err);
        return null;
    }
}
async function getLowestSubject(studentId) {
    const marks = await MarkRecord.find({ studentId });

    if (!marks.length) return null;

    const bySubject = {};

    marks.forEach(m => {
        if (!bySubject[m.subject]) {
            bySubject[m.subject] = { totalScore: 0, totalMax: 0 };
        }
        bySubject[m.subject].totalScore += m.score;
        bySubject[m.subject].totalMax += m.maxScore;
    });

    const subjectList = Object.entries(bySubject).map(([subject, data]) => ({
        subject,
        percentage: Math.round((data.totalScore / data.totalMax) * 100)
    }));

    subjectList.sort((a, b) => a.percentage - b.percentage);

    return subjectList[0];
}
async function getDepartmentInsights() {
    const sections = ["SE-A", "SE-B", "SE-C"];
    let result = [];

    for (const sec of sections) {
        const shortSec = sec.replace("SE-", "");

        const students = await Student.find({
            section: { $in: [sec, shortSec] }
        }).populate("userId");

        let totalRisk = 0;

        for (const s of students) {
            const risk = await computeStudentRisk(s.userId._id);
            if (risk) totalRisk += risk.riskScore;
        }

        const avgRisk = students.length
            ? Math.round(totalRisk / students.length)
            : 0;

        result.push({
            section: sec,
            riskScore: avgRisk
        });
    }

    result.sort((a, b) => b.riskScore - a.riskScore);
    return result;
}
function buildStudentFallbackReply(message, riskData, lowestSubject) {
    const msg = (message || "").toLowerCase();

    if (msg.includes("attendance")) {
        if (riskData.attPercentage < 75) {
            return `Your attendance is ${riskData.attPercentage}%, so your first focus should be attending classes regularly this week. Try not to miss any lecture and improve step by step.`;
        } else {
            return `Your attendance is already good at ${riskData.attPercentage}%. Focus on maintaining this consistency every week.`;
        }
    }

    if (msg.includes("marks") || msg.includes("improve")) {
        if (lowestSubject) {
            return `Your lowest performing subject is ${lowestSubject.subject} at ${lowestSubject.percentage}%. Start by revising that subject first and practice one weak topic daily.`;
        } else {
            return `To improve your marks, revise regularly, complete coursework on time, and focus first on your weakest topics.`;
        }
    }

    if (msg.includes("pending") || msg.includes("assignment")) {
        if (riskData.pendingCount > 0) {
            return `You currently have ${riskData.pendingCount} pending assignment(s). Complete the nearest pending task first, then clear the remaining one by one.`;
        } else {
            return `You do not have any pending assignments right now. Keep maintaining this progress.`;
        }
    }

    return `I’m here to support your academics. Your attendance is ${riskData.attPercentage}% and your marks are ${riskData.marksPercentage}%, so let’s focus on the areas that need improvement first.`;
}

// ==========================================
// 5. REST API ROUTES
// ==========================================

// --- HEALTH CHECK (TEST CONNECTION) ---
app.get('/api/test', (req, res) => {
    res.json({ message: "✅ Connection Successful! Frontend is talking to Backend." });
});

// --- AUTHENTICATION ---
app.post('/api/auth/register', async (req, res) => {
    try {
        const { name, email, password, role, rollNo, section } = req.body;
        
        let userExists = await User.findOne({ email });
        if (userExists) return res.status(400).json({ error: 'Email already in use' });

        const hashedPassword = await bcrypt.hash(password, 10);
        const newUser = await User.create({ name, email, password: hashedPassword, role });

        if (role === 'student') {
            await Student.create({ userId: newUser._id, rollNo, section });
        }

        res.status(201).json({ message: 'User registered successfully', userId: newUser._id });
    } catch (err) {
        res.status(500).json({ error: err.message });
    }
});

app.post('/api/auth/login', async (req, res) =>{
    try {
        const { email, password } = req.body;
        const user = await User.findOne({ email });
        if (!user) return res.status(400).json({ error: 'Invalid credentials' });

        const isMatch = await bcrypt.compare(password, user.password);
        if (!isMatch) return res.status(400).json({ error: 'Invalid credentials' });

        const token = jwt.sign({ id: user._id, role: user.role }, JWT_SECRET, { expiresIn: '1d' });
        res.json({ token, user: { id: user._id, name: user.name, role: user.role, email: user.email } });
    } catch (err) {
        res.status(500).json({ error: err.message });
    }
});


// --- ATTENDANCE SYSTEM ---
app.post('/api/attendance/session', authMiddleware, roleMiddleware(['faculty']), async (req, res) => {
    try {
        const { subject, section, durationMinutes } = req.body;
        const token = Math.floor(100000 + Math.random() * 900000).toString(); 
        const expiresAt = new Date();
        expiresAt.setMinutes(expiresAt.getMinutes() + (durationMinutes || 10));

        const session = await AttendanceSession.create({ facultyId: req.user._id, subject, section, token, expiresAt });
        res.json({ message: 'Live session started', session });
    } catch (err) {
        res.status(500).json({ error: err.message });
    }
});



app.post('/api/attendance/verify', authMiddleware, roleMiddleware(['student']), async (req, res) => {
    try {
        const { token } = req.body;
        const session = await AttendanceSession.findOne({ token, isActive: true });
        
        if (!session) return res.status(400).json({ error: 'Invalid or inactive session token' });
        if (new Date() > session.expiresAt) return res.status(400).json({ error: 'Session window has expired' });

        const existing = await AttendanceRecord.findOne({ sessionId: session._id, studentId: req.user._id });
        if (existing) return res.status(400).json({ error: 'Attendance already recorded' });

        const record = await AttendanceRecord.create({ sessionId: session._id, studentId: req.user._id, status: 'Present' });
        res.json({ message: 'Presence verified successfully!', record });
    } catch (err) {
        res.status(500).json({ error: err.message });
    }
});


// --- ACADEMICS (MARKS & ASSIGNMENTS) ---
app.post('/api/marks', authMiddleware, roleMiddleware(['faculty']), async (req, res) => {
    try {
        const { studentId, subject, examType, score, maxScore } = req.body;
        const mark = await MarkRecord.create({ studentId, facultyId: req.user._id, subject, examType, score, maxScore });
        res.json({ message: 'Marks saved', mark });
    } catch (err) {
        res.status(500).json({ error: err.message });
    }
});

app.post('/api/assignments', authMiddleware, roleMiddleware(['faculty']), async (req, res) => {
    try {
        const { subject, title, section, dueDate } = req.body;
        const assignment = await Assignment.create({ facultyId: req.user._id, subject, title, section, dueDate });
        res.json({ message: 'Assignment published', assignment });
    } catch (err) {
        res.status(500).json({ error: err.message });
    }
});

app.post('/api/assignments/:id/submit', authMiddleware, roleMiddleware(['student']), async (req, res) => {
    try {
        const assignmentId = req.params.id;
        const assignment = await Assignment.findById(assignmentId);
        if (!assignment) return res.status(404).json({ error: 'Assignment not found' });

        const isLate = new Date() > new Date(assignment.dueDate);
        const submission = await Submission.create({ assignmentId, studentId: req.user._id, status: isLate ? 'Late' : 'Submitted' });

        res.json({ message: 'Assignment submitted', submission });
    } catch (err) {
        res.status(500).json({ error: err.message });
    }
});


// --- AI RISK ENGINE PIPELINE ---
app.get('/api/risk/student/:id', authMiddleware, async (req, res) => {
    try {
        const studentId = req.params.id;
        
        // Check permissions: Students can only view themselves
        if (req.user.role === 'student' && req.user._id.toString() !== studentId) {
            return res.status(403).json({ error: 'Unauthorized to view this profile' });
        }
        
        // Check permissions: Guardians can only view their linked child
        if (req.user.role === 'guardian') {
            const childProfile = await Student.findOne({ guardianId: req.user._id });
            if (!childProfile || childProfile.userId.toString() !== studentId) {
                return res.status(403).json({ error: 'Unauthorized: Can only view your own child.' });
            }
        }

        const riskData = await computeStudentRisk(studentId);
        if (!riskData) return res.status(404).json({ error: 'Could not compute risk.' });
        res.json(riskData);
    } catch (err) {
        res.status(500).json({ error: err.message });
    }
});

// --- STUDENT AI CHATBOT ---
app.post('/api/student/chat', authMiddleware, roleMiddleware(['student']), async (req, res) => {
    try {
       const { message, history = [] } = req.body;

        if (!message) {
            return res.status(400).json({ error: 'Message is required' });
        }

        const studentId = req.user._id;

        // Get live risk + academic summary
        const riskData = await computeStudentRisk(studentId);
        const lowestSubject = await getLowestSubject(studentId);
        if (!riskData) {
            return res.status(404).json({ error: 'Could not load student data for AI chat.' });
        }

        const studentProfile = await Student.findOne({ userId: studentId });
        const assignments = studentProfile
            ? await Assignment.find({ section: studentProfile.section })
            : [];

        const submissions = await Submission.find({ studentId });
        const submittedIds = submissions.map(s => s.assignmentId.toString());

        const pendingAssignments = assignments
            .filter(a => !submittedIds.includes(a._id.toString()) && new Date() > new Date(a.dueDate))
            .map(a => a.title);

        const systemPrompt = `
You are EduGuard AI, a personalized academic mentor for exactly one student.

STUDENT DATA:
- Name: ${req.user.name}
- Attendance: ${riskData.attPercentage}%
- Marks: ${riskData.marksPercentage}%
- Lowest Performing Subject: ${lowestSubject ? `${lowestSubject.subject} (${lowestSubject.percentage}%)` : 'Not available'}
- Risk Score: ${riskData.riskScore}
- Risk Level: ${riskData.level}
- Pending Assignments Count: ${riskData.pendingCount}
- Pending Assignments: ${pendingAssignments.length ? pendingAssignments.join(', ') : 'None'}
- Engagement Level: ${riskData.engagementLevel}
- Risk Reasons: ${riskData.reasons.join(', ') || 'None'}
- Suggested Academic Action: ${riskData.suggestedAction}
- Conversation history:
${history.map(h => `${h.role}: ${h.text}`).join('\n')}


STRICT RULES:
1. Answer only as an academic support assistant for this student.
2. If asked general knowledge or unrelated questions, politely redirect to studies, attendance, marks, assignments, or improvement.
3. Be personalized. Use the student data naturally.
4. Keep reply short: 2 to 4 sentences.
5. Be warm, supportive, and practical.
6. Do not invent data.
7. Do not answer like a general chatbot.
8. If the student asks about marks or improvement, always mention the lowest performing subject first.

Student message: "${message}"
        `;

        if (!GEMINI_API_KEY) {
            return res.status(500).json({ error: 'Missing GEMINI_API_KEY in .env' });
        }

        const response = await fetch(
            `https://generativelanguage.googleapis.com/v1beta/models/gemini-2.5-flash:generateContent?key=${GEMINI_API_KEY}`,
            {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({
                    contents: [
                        {
                            parts: [{ text: systemPrompt }]
                        }
                    ]
                })
            }
        );


        const data = await response.json();

      if (!response.ok) {
    if (response.status === 429) {
        const fallbackReply = buildStudentFallbackReply(message, riskData, lowestSubject);
        return res.json({ reply: fallbackReply });
    }

    return res.status(response.status).json({
        error: data?.error?.message || 'AI service temporarily unavailable'
    });
}

       const reply =
    data?.candidates?.[0]?.content?.parts?.[0]?.text ||
    buildStudentFallbackReply(message, riskData, lowestSubject);

        res.json({ reply });

    } catch (err) {
        console.error("Student chat error:", err);
        res.status(500).json({ error: "AI error" });
    }
});

// HOD AI CHATBOT
// ==========================================
app.post('/api/faculty/chat', authMiddleware, roleMiddleware(['faculty']), async (req, res) => {
    try {
        const message = (req.body.message || "").trim().toLowerCase();
        if (!message) {
            return res.status(400).json({ error: 'Message is required' });
        }

        const allStudents = await Student.find().populate('userId');

        const riskResults = [];
        for (const s of allStudents) {
            const risk = await computeStudentRisk(s.userId._id);
            if (risk) {
                riskResults.push({
                    name: s.userId.name,
                    section: s.section,
                    ...risk
                });
            }
        }

        const criticalStudents = riskResults.filter(r => r.level === 'Critical' || r.riskScore >= 75);
        const highStudents = riskResults.filter(r => r.level === 'High');
        const mediumStudents = riskResults.filter(r => r.level === 'Medium');

        riskResults.sort((a, b) => b.riskScore - a.riskScore);
        const topStudent = riskResults[0];

        // quick smart replies
        if (message.includes("critical")) {
            if (!criticalStudents.length) {
                return res.json({ reply: "No critical-risk students right now. The most urgent cases are in the high-risk group." });
            }

            return res.json({
                reply: `${criticalStudents.length} student(s) are at critical risk. ${criticalStudents[0].name} needs immediate attention with ${criticalStudents[0].attPercentage}% attendance and ${criticalStudents[0].marksPercentage}% marks.`
            });
        }

        if (message.includes("top risk") || message.includes("who needs attention") || message.includes("urgent")) {
            return res.json({
                reply: `${topStudent.name} is the highest-risk student right now with a risk score of ${topStudent.riskScore}. Attendance is ${topStudent.attPercentage}% and marks are ${topStudent.marksPercentage}%.`
            });
        }

        if (message.includes("summary") || message.includes("overview")) {
            return res.json({
                reply: `Current class summary: ${criticalStudents.length} critical, ${highStudents.length} high-risk, and ${mediumStudents.length} medium-risk students. Highest attention is needed for ${topStudent.name}.`
            });
        }

        const facultyPrompt = `
You are EduGuard AI for Faculty.

LIVE CLASS DATA:
- Critical Students: ${criticalStudents.length}
- High Risk Students: ${highStudents.length}
- Medium Risk Students: ${mediumStudents.length}
- Highest Risk Student: ${topStudent ? `${topStudent.name}, attendance ${topStudent.attPercentage}%, marks ${topStudent.marksPercentage}%` : 'None'}

Top at-risk students:
${riskResults.slice(0, 5).map(r => `- ${r.name} | Section ${r.section} | Risk ${r.riskScore} | Attendance ${r.attPercentage}% | Marks ${r.marksPercentage}%`).join('\n')}

RULES:
1. Respond as a faculty assistant.
2. Focus only on students, risks, attendance, marks, and interventions.
3. Give concise, action-oriented replies.

Faculty asks: "${req.body.message}"
        `;

        const response = await fetch(
            `https://generativelanguage.googleapis.com/v1beta/models/gemini-2.5-flash:generateContent?key=${GEMINI_API_KEY}`,
            {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({
                    contents: [{ parts: [{ text: facultyPrompt }] }]
                })
            }
        );

        const data = await response.json();

        if (!response.ok) {
            return res.status(response.status).json({
                error: data?.error?.message || 'AI service temporarily unavailable'
            });
        }

        const reply =
            data?.candidates?.[0]?.content?.parts?.[0]?.text ||
            'Unable to generate faculty insight right now.';

        res.json({ reply });

    } catch (err) {
        console.error("Faculty chat error:", err);
        res.status(500).json({ error: "AI error" });
    }
});
app.post('/api/hod/chat', authMiddleware, roleMiddleware(['hod']), async (req, res) => {
    try {
        const message = (req.body.message || "").toLowerCase();

        const insights = await getDepartmentInsights();

        if (!insights || insights.length === 0) {
            return res.json({ reply: "No department data available right now." });
        }

        const highestRiskSection = insights[0];
        if (!highestRiskSection || highestRiskSection.riskScore === 0) {
    return res.json({
        reply: "Department risk data is still being calculated. Please review the live dashboard cards for the latest alerts."
    });
}

        if (
            message.includes("highest risk") ||
            message.includes("riskiest section") ||
            message.includes("which section")
        ) {
            return res.json({
               reply: `${highestRiskSection.section} currently has the highest department risk score of ${highestRiskSection.riskScore}. This section should be monitored first.`
            });
        }

        if (message.includes("critical students")) {
            return res.json({
               reply: "Critical student count is available on the dashboard summary cards. Dynamic count integration is in progress."
            });
        }

        if (message.includes("summary") || message.includes("department risk")) {
            return res.json({
                reply: `Top risk section: ${highestRiskSection.section}. Risk score: ${highestRiskSection.riskScore}. Monitor this section first.`
            });
        }

        return res.json({
           reply: `Current department alert: ${highestRiskSection.section} is the most at-risk section with score ${highestRiskSection.riskScore}.`
        });


    } catch (err) {
        console.error("HOD chat error:", err);
        res.status(500).json({ error: "AI error" });
    }
});
app.get('/api/hod/overview', authMiddleware, roleMiddleware(['hod']), async (req, res) => {
    try {
        const insights = await getDepartmentInsights();
        const allStudents = await Student.find().populate('userId');

        const risks = await Promise.all(
            allStudents.map(s => computeStudentRisk(s.userId._id))
        );

        const validRisks = risks.filter(Boolean);

        const criticalCount = validRisks.filter(r => r.riskScore >= 75).length;
        const watchCount = validRisks.filter(r => r.riskScore >= 30 && r.riskScore < 75).length;
        const safeCount = validRisks.filter(r => r.riskScore < 30).length;

        const avgAttendance = validRisks.length
            ? Math.round(validRisks.reduce((sum, r) => sum + r.attPercentage, 0) / validRisks.length)
            : 0;

        const avgCoursework = validRisks.length
            ? Math.round(validRisks.reduce((sum, r) => sum + (100 - r.pendingCount * 10), 0) / validRisks.length)
            : 0;

        const facultyCompliance = 94; // keep demo for now, or replace later with real logic

        res.json({
            sections: insights,
            criticalCount,
            watchCount,
            safeCount,
            avgAttendance,
            avgCoursework,
            facultyCompliance
        });

    } catch (err) {
        res.status(500).json({ error: err.message });
    }
});

// Fetch Guardian's Linked Child
app.get('/api/guardian/child', authMiddleware, roleMiddleware(['guardian']), async (req, res) => {
    try {
        const studentProfile = await Student.findOne({ guardianId: req.user._id }).populate('userId', 'name email');
        if (!studentProfile) return res.status(404).json({ error: 'No child linked to this guardian account.' });

        const riskData = await computeStudentRisk(studentProfile.userId._id);
        
        res.json({
            studentId: studentProfile.userId._id,
            studentName: studentProfile.userId.name,
            rollNo: studentProfile.rollNo,
            section: studentProfile.section,
            riskInfo: riskData
        });
    } catch (err) {
        res.status(500).json({ error: err.message });
    }
});

app.get('/api/risk/section/:section', authMiddleware, roleMiddleware(['faculty', 'hod']), async (req, res) => {
    try {
        const students = await Student.find({ section: req.params.section }).populate('userId', 'name email');
        const riskReports = await Promise.all(
            students.map(async (student) => {
                const report = await computeStudentRisk(student.userId._id);
                return { student: student.userId, riskInfo: report };
            })
        );
        riskReports.sort((a, b) => b.riskInfo.riskScore - a.riskInfo.riskScore);
        res.json(riskReports);
    } catch (err) {
        res.status(500).json({ error: err.message });
    }
});


// ==========================================
// 6. AUTO-SEEDING DATABASE WITH 3 STUDENTS
// ==========================================
async function seedDatabase() {
    try {
        // Check if HOD exists to determine if we need to re-seed everything
        const hodCount = await User.countDocuments({ role: 'hod' });
        if (hodCount > 0) return; 

        console.log('🌱 Generating database seeds for all roles (Students, Faculty, HOD, Guardian)...');
        
        // Clear collections just to be safe
        await User.deleteMany({});
        await Student.deleteMany({});
        await AttendanceRecord.deleteMany({});
        await MarkRecord.deleteMany({});
        await Assignment.deleteMany({});
        await Submission.deleteMany({});
        await AttendanceSession.deleteMany({});
        
        const pwd = await bcrypt.hash('password123', 10);
        
        // --- Create HOD, Faculty ---
        const hod = await User.create({ name: 'Dr. Sharma', email: 'sharma@hod.com', password: pwd, role: 'hod' });
        const faculty = await User.create({ name: 'Prof. Vaishali', email: 'vaishali@faculty.com', password: pwd, role: 'faculty' });
        
        // --- Create 3 Specific Guardians ---
        const g1 = await User.create({ name: 'Mr. Dike', email: 'guardian.vedant@parent.com', password: pwd, role: 'guardian' });
        const g2 = await User.create({ name: 'Mr. Patil', email: 'guardian.yuvraj@parent.com', password: pwd, role: 'guardian' });
        const g3 = await User.create({ name: 'Mr. Sonar', email: 'guardian.tejashree@parent.com', password: pwd, role: 'guardian' });

        // --- Create Users for 3 Students ---
        const u1 = await User.create({ name: 'Vedant', email: 'vedant@student.com', password: pwd, role: 'student' });
        const u2 = await User.create({ name: 'yuvraj', email: 'yuvraj@student.com', password: pwd, role: 'student' });
        const u3 = await User.create({ name: 'Tejashree', email: 'Tejashree@student.com', password: pwd, role: 'student' });

        // Create Student Profiles (All in SE-B Section) mapped to their specific Guardian
        await Student.create([
            { userId: u1._id, rollNo: '101', section: 'SE-B', guardianId: g1._id },
            { userId: u2._id, rollNo: '102', section: 'SE-B', guardianId: g2._id },
            { userId: u3._id, rollNo: '103', section: 'SE-B', guardianId: g3._id }
        ]);

        // Helper function to seed exact attendance percentage
        // Total sessions are fixed to 40 in `computeStudentRisk`
        const dummySession = await AttendanceSession.create({ facultyId: faculty._id, subject: 'AI', section: 'SE-B', token: '0000', expiresAt: new Date() });
        const seedAtt = async (studentId, presentCount) => {
            for(let i=0; i<presentCount; i++) {
                await AttendanceRecord.create({ sessionId: dummySession._id, studentId, status: 'Present' });
            }
        };

        // --------------------------------------------------
        // Student 1: Vedant (High Risk)
        // 45% Attendance (18/40), 38% Marks, 3 Pending
        // --------------------------------------------------
        await seedAtt(u1._id, 18); // 18 / 40 = 45%
        await MarkRecord.create({ studentId: u1._id, facultyId: faculty._id, subject: 'AI', examType: 'Midterm', score: 38, maxScore: 100 });

        // --------------------------------------------------
        // Student 2: yuvraj (Medium Risk)
        // 68% Attendance (27/40), 56% Marks, 1 Pending
        // --------------------------------------------------
        await seedAtt(u2._id, 27); // 27 / 40 = 67.5% -> rounds to 68%
        await MarkRecord.create({ studentId: u2._id, facultyId: faculty._id, subject: 'AI', examType: 'Midterm', score: 56, maxScore: 100 });

        // --------------------------------------------------
        // Student 3: Tejashree (Low Risk)
        // 88% Attendance (35/40), 82% Marks, 0 Pending
        // --------------------------------------------------
        await seedAtt(u3._id, 35); // 35 / 40 = 87.5% -> rounds to 88%
        await MarkRecord.create({ studentId: u3._id, facultyId: faculty._id, subject: 'AI', examType: 'Midterm', score: 82, maxScore: 100 });


        // --------------------------------------------------
        // Assignments & Submissions
        // Create 3 past-due assignments for section SE-B
        // --------------------------------------------------
        const pastDate = new Date(); pastDate.setDate(pastDate.getDate() - 5);
        const a1 = await Assignment.create({ facultyId: faculty._id, subject: 'AI', title: 'Task 1', section: 'SE-B', dueDate: pastDate });
        const a2 = await Assignment.create({ facultyId: faculty._id, subject: 'AI', title: 'Task 2', section: 'SE-B', dueDate: pastDate });
        const a3 = await Assignment.create({ facultyId: faculty._id, subject: 'AI', title: 'Task 3', section: 'SE-B', dueDate: pastDate });

        // Vedant submits 0 -> 3 pending
        
        // yuvraj submits 2 -> 1 pending
        await Submission.create({ assignmentId: a1._id, studentId: u2._id, status: 'Submitted' });
        await Submission.create({ assignmentId: a2._id, studentId: u2._id, status: 'Submitted' });

        // Tejashree submits 3 -> 0 pending
        await Submission.create({ assignmentId: a1._id, studentId: u3._id, status: 'Submitted' });
        await Submission.create({ assignmentId: a2._id, studentId: u3._id, status: 'Submitted' });
        await Submission.create({ assignmentId: a3._id, studentId: u3._id, status: 'Submitted' });

        console.log('✅ Database Seeded Successfully!');
        console.log('-------------------------------------------');
        console.log('Use these accounts to log in (Password: password123 for all)');
        console.log('--- STUDENTS ---');
        console.log('1. vedant@student.com (High Risk)');
        console.log('2. yuvraj@student.com  (Medium Risk)');
        console.log('3. Tejashree@student.com  (Low Risk)');
        console.log('--- GUARDIANS ---');
        console.log('4. guardian.vedant@parent.com    (Sees Vedant - Critical)');
        console.log('5. guardian.yuvraj@parent.com    (Sees Yuvraj - Med Risk)');
        console.log('6. guardian.tejashree@parent.com (Sees Tejashree - Safe)');
        console.log('--- STAFF ---');
        console.log('7. vaishali@faculty.com (Faculty Portal)');
        console.log('8. sharma@hod.com       (HOD Portal)');
        console.log('-------------------------------------------');

    } catch (err) {
        console.error('❌ Seeding failed:', err);
    }
}
app.post('/api/gemini', async (req, res) => {
    try {
        const { prompt } = req.body;

        console.log('Prompt received:', prompt);
        console.log('Gemini key loaded:', !!GEMINI_API_KEY);

        if (!prompt) {
            return res.status(400).json({ error: 'Prompt is required' });
        }

        if (!GEMINI_API_KEY) {
            return res.status(500).json({ error: 'Missing GEMINI_API_KEY in .env' });
        }
const response = await fetch(
`https://generativelanguage.googleapis.com/v1beta/models/gemini-2.5-flash:generateContent?key=${GEMINI_API_KEY}`,
{
    method: 'POST',
    headers: {
        'Content-Type': 'application/json'
    },
    body: JSON.stringify({
        contents: [
            {
                parts: [
                    { text: prompt }
                ]
            }
        ]
    })
}
);

        const data = await response.json();
        console.log('Gemini raw response:', data);

        if (!response.ok) {
            console.error('Gemini API error response:', data);
            return res.status(response.status).json({
    error: data?.error?.message || 'AI service temporarily unavailable'
});
        }

        const reply =
            data?.candidates?.[0]?.content?.parts?.[0]?.text ||
            'No response from Gemini.';

        res.json({ reply });

    } catch (error) {
        console.error('Gemini backend error FULL:', error);
        res.status(500).json({
            error: error.message || 'Internal server error while contacting Gemini'
        });
    }
});

// ==========================================
// 7. SERVER STARTUP
// ==========================================
app.listen(PORT, () => {
    console.log(`🚀 EduGuard AI Backend running on http://localhost:${PORT}`);
});