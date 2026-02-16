<?php
class SecurityAnalyzer
{
    private $userModel;

    public function __construct($userModel)
    {
        $this->userModel = $userModel;
    }

    /**
     * Analyzes the Request IP/UA against the Stored IP/UA
     * Returns: ['action' => 'ALLOW' | 'BLOCK', 'new_score' => int]
     */
    public function assessRisk($userId, $tokenId, $storedIp, $storedUa, $currentScore)
    {
        $currentIp = $_SERVER['REMOTE_ADDR'];
        $currentUa = $_SERVER['HTTP_USER_AGENT'] ?? 'Unknown';

        $scoreAdded = 0;
        $reasons = [];

        if ($storedIp && $currentIp !== $storedIp) {
            $scoreAdded += 1;
            $reasons[] = "IP Changed";
        }

        if ($storedUa && $currentUa !== $storedUa) {
            $scoreAdded += 1;
            $reasons[] = "User Agent Changed";
        }

        if ($scoreAdded > 0) {
            $this->userModel->incrementRiskScore($tokenId, $scoreAdded);
        }

        $newScore = $currentScore + $scoreAdded;

        // Check Threshold
        if ($newScore >= 10) {
            return [
                'action' => 'BLOCK',
                'new_score' => $newScore,
                'reason' => 'Risk Score exceeded safety threshold'
            ];
        }

        return [
            'action' => 'ALLOW',
            'new_score' => $newScore,
            'reason' => !empty($reasons) ? implode(", ", $reasons) : "No changes detected"
        ];
    }
}
?>