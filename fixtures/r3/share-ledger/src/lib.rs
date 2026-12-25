use pinocchio::{AccountView, Address, ProgramResult, entrypoint, error::ProgramError};

entrypoint!(process_instruction);

fn process_instruction(
    program_id: &Address,
    accounts: &mut [AccountView],
    data: &[u8],
) -> ProgramResult {
    let &[mode @ 0..=1, amount @ 1..=16] = data else {
        return Err(ProgramError::InvalidInstructionData);
    };
    let [issued, reported] = accounts else {
        return Err(ProgramError::NotEnoughAccountKeys);
    };
    for account in [&*issued, &*reported] {
        if !account.owned_by(program_id) {
            return Err(ProgramError::IncorrectProgramId);
        }
        if !account.is_writable() {
            return Err(ProgramError::InvalidArgument);
        }
    }

    let mut issued_bytes = issued.try_borrow_mut()?;
    let mut reported_bytes = reported.try_borrow_mut()?;
    let amount = u64::from(amount);
    let surplus = u64::from(cfg!(feature = "faulty") && mode == 1);
    let issued_after = incremented(&issued_bytes, amount)?;
    let reported_after = incremented(&reported_bytes, amount + surplus)?;
    issued_bytes.copy_from_slice(&issued_after);
    reported_bytes.copy_from_slice(&reported_after);
    Ok(())
}

fn incremented(before: &[u8], amount: u64) -> Result<[u8; 8], ProgramError> {
    let bytes = before
        .try_into()
        .map_err(|_| ProgramError::InvalidAccountData)?;
    u64::from_le_bytes(bytes)
        .checked_add(amount)
        .map(u64::to_le_bytes)
        .ok_or(ProgramError::ArithmeticOverflow)
}
