/**
 * Tracks cumulative spend against the hard cap established in the capability lease.
 * Immediately rejects calls when remaining budget is insufficient.
 */
export class SpendBreaker {
  private _budgetLimitCents: number;
  private _cumulativeSpendCents: number = 0;
  private _reservedSpendCents: number = 0;

  constructor(initialBudgetLimitCents: number) {
    this._budgetLimitCents = initialBudgetLimitCents;
  }

  public get budgetLimitCents(): number {
    return this._budgetLimitCents;
  }

  public get currentSpendCents(): number {
    return this._cumulativeSpendCents;
  }

  public get remainingBudgetCents(): number {
    return Math.max(0, this._budgetLimitCents - this._cumulativeSpendCents - this._reservedSpendCents);
  }

  public lowerBudget(newLimitCents: number): void {
    if (typeof newLimitCents === 'number' && Number.isFinite(newLimitCents) && newLimitCents >= 0) {
      const cleanLimit = Math.round(newLimitCents);
      if (cleanLimit < this._budgetLimitCents) {
        this._budgetLimitCents = cleanLimit;
      }
    }
  }

  /**
   * Checks whether an estimated charge can proceed without tripping the breaker
   */
  public canSpend(estimatedCostCents: number = 0): boolean {
    if (typeof estimatedCostCents !== 'number' || !Number.isFinite(estimatedCostCents) || estimatedCostCents < 0) {
      return false;
    }
    const cleanCost = Math.round(estimatedCostCents);
    return (this._cumulativeSpendCents + this._reservedSpendCents + cleanCost) <= this._budgetLimitCents;
  }

  /**
   * Atomically reserves budget before tool execution
   */
  public reserve(costCents: number = 0): boolean {
    if (typeof costCents !== 'number' || !Number.isFinite(costCents) || costCents < 0) {
      return false;
    }
    const cleanCost = Math.round(costCents);
    if ((this._cumulativeSpendCents + this._reservedSpendCents + cleanCost) > this._budgetLimitCents) {
      return false;
    }
    this._reservedSpendCents += cleanCost;
    return true;
  }

  /**
   * Commits an actual spend deduction to the ledger
   */
  public commit(costCents: number): {
    tripped: boolean;
    remaining: number;
  } {
    if (typeof costCents !== 'number' || !Number.isFinite(costCents) || costCents < 0) {
      return { tripped: true, remaining: this.remainingBudgetCents };
    }
    const cleanCost = Math.round(costCents);
    this._reservedSpendCents = Math.max(0, this._reservedSpendCents - cleanCost);
    this._cumulativeSpendCents += cleanCost;
    const tripped = this._cumulativeSpendCents >= this._budgetLimitCents;
    return {
      tripped,
      remaining: this.remainingBudgetCents
    };
  }

  /**
   * Releases a reservation if tool execution fails
   */
  public release(costCents: number): void {
    if (typeof costCents !== 'number' || !Number.isFinite(costCents) || costCents < 0) {
      return;
    }
    this._reservedSpendCents = Math.max(0, this._reservedSpendCents - Math.round(costCents));
  }

  /**
   * Commits an actual spend deduction to the ledger (compat wrapper)
   */
  public recordSpend(actualCostCents: number): {
    tripped: boolean;
    remaining: number;
  } {
    return this.commit(actualCostCents);
  }

  public reset(): void {
    this._cumulativeSpendCents = 0;
    this._reservedSpendCents = 0;
  }
}
