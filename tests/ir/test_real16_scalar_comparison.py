"""Known scalar comparisons reuse the canonical bitvector comparison owner."""
import pytest

from inertia.ir import real16_invocation_domain as owner


@pytest.mark.parametrize('op,left,right,expected',[
    ('Iop_CmpNE16',0,0,0),('Iop_CmpNE16',5,0,1),
    ('Iop_CmpEQ16',0x10000,0,1),('Iop_CmpEQ1',2,0,1),
    ('Iop_CmpLT16S',0xffff,0,1),('Iop_CmpLT16U',0xffff,0,0),
    ('Iop_CmpGE32S',0x80000000,0,0),('Iop_CmpGE32U',0x80000000,0,1),
    ('Iop_CmpLE64S',0xffffffffffffffff,0,1),
    ('Iop_CmpGT8U',0xff,1,1),('Iop_CmpEQ17',1,1,None),
])
def test_known_compare_uses_declared_width_and_signedness(op,left,right,expected):
    assert owner._eval_binary_op_8616(op,left,right) == expected

@pytest.mark.parametrize('known',[False,True])
def test_comparison_tmp_never_invents_unknown_operand(known):
    dst=owner.IRValue(space=owner.MemSpace.TMP,name='t7',size=1,source_tmp=7)
    left=owner.IRValue(space=owner.MemSpace.REG,name='ax',size=2)
    right=owner.IRValue(space=owner.MemSpace.CONST,const=0,size=2)
    row=owner.IRInstr(op='Iop_CmpNE16',dst=dst,args=(left,right),size=1,addr=0x10000)
    temps={7:99}
    owner._simulate_tmp_write_8616(row,dst,{'ax':5} if known else {},temps)
    assert temps == ({7:1} if known else {})


@pytest.mark.parametrize('op,left,right,expected', [
    ('Iop_Add16', 512, 4, 516),
    ('Iop_Add32', 512, 4, 516),
    ('Iop_Add64', 512, 4, 516),
    ('Iop_Sub32', 0x10000, 2, 0xfffe),
    ('Iop_Mul32', 0x10000, 0x10000, 0),
    ('Iop_And32', 0xff00, 0xf0f0, 0xf000),
    ('Iop_Or64', 0xff, 0x10000, 0x100ff),
    ('Iop_Xor32', 0xff, 0xff, 0),
    ('Iop_Shl32', 512, 4, 8192),
    ('Iop_Shl64', 1, 40, 1 << 40),
    ('Iop_Shr32', 0x10000, 4, 0x1000),
    ('Iop_Shl16', 0x10000, 1, 0),
])
def test_whitelisted_binop_masks_at_declared_bit_width(op, left, right, expected):
    """Parent red: compiled C-int shift wrapped 32/64-bit masks to zero.

    Under the Cython-compiled tree ``mask = (1 << width) - 1`` evaluated to
    0 for width 32/64 (C undefined behavior for a 32-bit ``int`` literal
    shifted by >= 32), so every whitelisted 32/64-bit binop returned 0 and
    the invocation census refused ``store_address_unproven`` at the first
    address computation (e.g. ``SS<<4 + SP-2``).
    """
    assert owner._eval_binary_op_8616(op, left, right) == expected
