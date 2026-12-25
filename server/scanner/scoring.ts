import type { Confidence, ModuleExecutionResult, RawFinding, ScoreBreakdown, Severity } from '../types.ts';

const BASE_DEDUCTION: Record<Severity, number> = {
  CRITICAL: 25,
  HIGH: 15,
  MEDIUM: 8,
  LOW: 3,
  INFORMATIONAL: 0,
};

const CONFIDENCE_MULTIPLIER: Record<Confidence, number> = {
  HIGH: 1.0,
  MEDIUM: 0.7,
  LOW: 0.4,
};

const CATEGORY_MULTIPLIER = {
  CONFIRMED_VULNERABILITY: 1.0,
  SECURITY_MISCONFIGURATION: 0.9,
  POTENTIAL_RISK: 0.7,
  INFORMATIONAL_OBSERVATION: 0.0,
  INCONCLUSIVE_RESULT: 0.0,
} as const;

export const SCORING_FORMULA_DOCUMENTATION =
  'Starts at 100 points. For every finding with status FAIL or WARNING, points are deducted as: baseSeverityWeight (Critical=25, High=15, Medium=8, Low=3, Informational=0) × confidenceMultiplier (High=1.0, Medium=0.7, Low=0.4) × categoryMultiplier (Confirmed=1.0, Misconfiguration=0.9, PotentialRisk=0.7, Informational/Inconclusive=0). Untested or errored modules are excluded from PASS coverage and never raise the score. Minimum score is 0. This score is an assessment indicator, not a guarantee of security.';

export function calculateSecurityScore(
  modules: ModuleExecutionResult[],
  allFindings: RawFinding[]
): ScoreBreakdown {
  const totalModules = modules.length;
  // Strictly count only modules that actually completed without ERROR/NOT_TESTED as tested coverage
  const testedModules = modules.filter(
    (m) => m.status === 'PASS' || m.status === 'FAIL' || m.status === 'WARNING'
  ).length;
  const coveragePercent =
    totalModules > 0 ? Math.round((testedModules / totalModules) * 1000) / 10 : 0;

  const severityCounts: Record<Severity, number> = {
    CRITICAL: 0,
    HIGH: 0,
    MEDIUM: 0,
    LOW: 0,
    INFORMATIONAL: 0,
  };

  let totalDeducted = 0;
  const deductions: ScoreBreakdown['deductions'] = [];

  for (const f of allFindings) {
    severityCounts[f.severity] += 1;

    if (f.status !== 'FAIL' && f.status !== 'WARNING') continue;
    const base = BASE_DEDUCTION[f.severity];
    if (base === 0) continue;

    const confMult = CONFIDENCE_MULTIPLIER[f.confidence] ?? 0.7;
    const catMult = CATEGORY_MULTIPLIER[f.category] ?? 0.7;
    const rawDeduct = base * confMult * catMult;
    const pointsDeducted = Math.round(rawDeduct * 10) / 10;

    if (pointsDeducted > 0) {
      totalDeducted += pointsDeducted;
      deductions.push({
        checkId: f.check_id,
        title: f.title,
        severity: f.severity,
        category: f.category,
        confidence: f.confidence,
        pointsDeducted,
      });
    }
  }

  // Also apply a small penalty if coverage is zero so a fully failed scan never shows 100
  const overallScore =
    testedModules === 0 ? 0 : Math.max(0, Math.min(100, Math.round(100 - totalDeducted)));

  return {
    overallScore,
    coveragePercent,
    testedModules,
    totalModules,
    deductions,
    severityCounts,
    formulaDescription: SCORING_FORMULA_DOCUMENTATION,
  };
}
