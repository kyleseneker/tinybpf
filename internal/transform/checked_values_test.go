package transform

import "testing"

func TestComputeAfterChecks(t *testing.T) {
	testRewrite(t, []rewriteCase{
		{
			name: "an index into an array computed ahead of a loop that checks it",
			body: `entry:
  %0 = zext i32 %w to i64
  %1 = getelementptr i32, ptr @words, i64 %0
  br label %loop
loop:
  %2 = icmp ult i32 %w, 16
  br i1 %2, label %in, label %next
in:
  %3 = load i32, ptr %1, align 4, !dbg !6
  br label %next
next:
  %4 = call i1 @more()
  br i1 %4, label %loop, label %done
done:
  ret i32 0`,
			want: `entry:
  %0 = zext i32 %w to i64
  %1 = getelementptr i32, ptr @words, i64 %0
  br label %loop
loop:
  %2 = icmp ult i32 %w, 16
  %checked.0 = call i32 asm sideeffect "", "=r,0"(i32 %w) nounwind
  %checked.1 = icmp ult i32 %checked.0, 16
  br i1 %checked.1, label %in, label %next
in:
  %checked.2 = zext i32 %checked.0 to i64
  %checked.3 = getelementptr i32, ptr @words, i64 %checked.2
  %3 = load i32, ptr %checked.3, align 4, !dbg !6
  br label %next
next:
  %4 = call i1 @more()
  br i1 %4, label %loop, label %done
done:
  ret i32 0`,
		},
		{
			name: "an index that llc would compute ahead of the loop",
			body: `entry:
  br label %loop
loop:
  %0 = xor i32 %w, 7
  %1 = icmp ugt i32 %0, 15
  br i1 %1, label %done, label %in
in:
  %2 = add i32 %0, 1
  %3 = zext i32 %2 to i64
  %4 = getelementptr i32, ptr @words, i64 %3
  store i32 1, ptr %4, align 4
  br label %loop
done:
  ret i32 0`,
			want: `entry:
  br label %loop
loop:
  %0 = xor i32 %w, 7
  %1 = icmp ugt i32 %0, 15
  %checked.0 = call i32 asm sideeffect "", "=r,0"(i32 %0) nounwind
  %checked.1 = icmp ugt i32 %checked.0, 15
  br i1 %checked.1, label %done, label %in
in:
  %2 = add i32 %checked.0, 1
  %3 = zext i32 %2 to i64
  %4 = getelementptr i32, ptr @words, i64 %3
  store i32 1, ptr %4, align 4
  br label %loop
done:
  ret i32 0`,
		},
		{
			name: "an index that each pass of a loop loads is left",
			body: `entry:
  br label %loop
loop:
  %0 = load i32, ptr @n, align 4
  %1 = icmp ugt i32 %0, 15
  br i1 %1, label %done, label %in
in:
  %2 = zext i32 %0 to i64
  %3 = getelementptr i32, ptr @words, i64 %2
  store i32 1, ptr %3, align 4
  br label %loop
done:
  ret i32 0`,
		},
		{
			name: "a value checked in two branches, and a size",
			body: `entry:
  %0 = add i32 %w, -8
  %1 = zext i32 %0 to i64
  %2 = icmp ugt i32 %w, 7
  br i1 %2, label %low, label %done, !dbg !5
low:
  %3 = icmp ult i32 %w, 24
  %4 = and i1 %2, %3
  br i1 %4, label %both, label %done
both:
  %5 = call i64 @read(ptr @words, i64 %1)
  br label %done
done:
  ret i32 0`,
			want: `entry:
  %0 = add i32 %w, -8
  %1 = zext i32 %0 to i64
  %2 = icmp ugt i32 %w, 7
  %checked.0 = call i32 asm sideeffect "", "=r,0"(i32 %w) nounwind, !dbg !5
  %checked.2 = icmp ugt i32 %checked.0, 7
  br i1 %checked.2, label %low, label %done, !dbg !5
low:
  %3 = icmp ult i32 %checked.0, 24
  %4 = and i1 %2, %3
  %checked.1 = call i32 asm sideeffect "", "=r,0"(i32 %checked.0) nounwind
  %checked.3 = icmp ugt i32 %checked.1, 7
  %checked.4 = icmp ult i32 %checked.1, 24
  %checked.5 = and i1 %checked.3, %checked.4
  br i1 %checked.5, label %both, label %done
both:
  %checked.6 = add i32 %checked.1, -8
  %checked.7 = zext i32 %checked.6 to i64
  %5 = call i64 @read(ptr @words, i64 %checked.7)
  br label %done
done:
  ret i32 0`,
		},
		{
			name: "the limit of a loop, which starts where the branch leads",
			body: `entry:
  %0 = zext i32 %w to i64
  %1 = icmp ult i32 %w, 16
  br i1 %1, label %loop, label %done
loop:
  %2 = phi i64 [ 0, %entry ], [ %3, %loop ]
  %3 = add i64 %2, 1
  %4 = icmp ult i64 %3, %0
  br i1 %4, label %loop, label %done
done:
  ret i32 0`,
			want: `entry:
  %0 = zext i32 %w to i64
  %1 = icmp ult i32 %w, 16
  %checked.0 = call i32 asm sideeffect "", "=r,0"(i32 %w) nounwind
  %checked.1 = icmp ult i32 %checked.0, 16
  br i1 %checked.1, label %tinybpf.edge.3, label %done
loop:
  %2 = phi i64 [ 0, %tinybpf.edge.3 ], [ %3, %loop ]
  %3 = add i64 %2, 1
  %4 = icmp ult i64 %3, %checked.2
  br i1 %4, label %loop, label %done
done:
  ret i32 0
tinybpf.edge.3:
  %checked.2 = zext i32 %checked.0 to i64
  br label %loop`,
		},
		{
			name: "a value that an equality gives, and an address that a phi chooses",
			body: `entry:
  %0 = zext i32 %w to i64
  %1 = getelementptr i32, ptr @words, i64 %0
  %2 = icmp eq i32 %w, 3
  br i1 %2, label %three, label %other
three:
  br label %done
other:
  %3 = load i32, ptr %1, align 4
  br label %done
done:
  %4 = phi ptr [ %1, %three ], [ @words, %other ]
  %5 = load i32, ptr %4, align 4
  ret i32 0`,
			want: `entry:
  %0 = zext i32 %w to i64
  %1 = getelementptr i32, ptr @words, i64 %0
  %2 = icmp eq i32 %w, 3
  %checked.0 = call i32 asm sideeffect "", "=r,0"(i32 %w) nounwind
  %checked.1 = icmp eq i32 %checked.0, 3
  br i1 %checked.1, label %three, label %other
three:
  %checked.2 = zext i32 %checked.0 to i64
  %checked.3 = getelementptr i32, ptr @words, i64 %checked.2
  br label %done
other:
  %3 = load i32, ptr %1, align 4
  br label %done
done:
  %4 = phi ptr [ %checked.3, %three ], [ @words, %other ]
  %5 = load i32, ptr %4, align 4
  ret i32 0`,
		},
		{
			name: "a part of the index computed after the check, for two checks",
			body: `entry:
  %0 = zext i32 %w to i64
  %1 = icmp ult i32 %w, 32
  br i1 %1, label %in, label %done
in:
  %2 = add i64 %0, 1
  %3 = getelementptr i8, ptr @bytes, i64 %2
  store i8 0, ptr %3, align 1
  %4 = icmp ult i32 %w, 8
  br i1 %4, label %deeper, label %done
deeper:
  %5 = getelementptr i32, ptr @words, i64 %2
  store i32 0, ptr %5, align 4
  br label %done
done:
  ret i32 0`,
			want: `entry:
  %0 = zext i32 %w to i64
  %1 = icmp ult i32 %w, 32
  %checked.0 = call i32 asm sideeffect "", "=r,0"(i32 %w) nounwind
  %checked.2 = icmp ult i32 %checked.0, 32
  br i1 %checked.2, label %in, label %done
in:
  %checked.4 = zext i32 %checked.0 to i64
  %2 = add i64 %checked.4, 1
  %3 = getelementptr i8, ptr @bytes, i64 %2
  store i8 0, ptr %3, align 1
  %4 = icmp ult i32 %checked.0, 8
  %checked.1 = call i32 asm sideeffect "", "=r,0"(i32 %checked.0) nounwind
  %checked.3 = icmp ult i32 %checked.1, 8
  br i1 %checked.3, label %deeper, label %done
deeper:
  %checked.5 = zext i32 %checked.1 to i64
  %checked.6 = add i64 %checked.5, 1
  %5 = getelementptr i32, ptr @words, i64 %checked.6
  store i32 0, ptr %5, align 4
  br label %done
done:
  ret i32 0`,
		},
		{
			name: "an index computed after the check is left",
			body: `entry:
  %0 = icmp ult i32 %w, 16
  br i1 %0, label %in, label %done
in:
  %1 = zext i32 %w to i64
  %2 = getelementptr i32, ptr @words, i64 %1
  %3 = load i32, ptr %2, align 4
  br label %done
done:
  ret i32 0`,
		},
		{
			name: "an index not bounded where it is used is left",
			body: `entry:
  %0 = zext i32 %w to i64
  %1 = getelementptr i32, ptr @words, i64 %0
  %2 = icmp ult i32 %w, 16
  br i1 %2, label %in, label %out
in:
  br label %out
out:
  %3 = load i32, ptr %1, align 4
  %4 = icmp ne i32 %w, 3
  br i1 %4, label %other, label %done
other:
  %5 = load i32, ptr %1, align 4
  br label %done
done:
  ret i32 0`,
		},
		{
			name: "the address of a packet that the program compares is left",
			body: `entry:
  %0 = zext i32 %w to i64
  %1 = load ptr, ptr @data, align 8
  %2 = getelementptr i8, ptr %1, i64 %0
  %3 = icmp ult i32 %w, 64
  br i1 %3, label %in, label %done
in:
  %4 = getelementptr i8, ptr %2, i64 4
  %5 = load ptr, ptr @end, align 8
  %6 = icmp ugt ptr %4, %5
  br i1 %6, label %done, label %read
read:
  %7 = load i32, ptr %2, align 1
  br label %done
done:
  ret i32 0`,
		},
		{
			name: "so is a number that an address is made of",
			body: `entry:
  %0 = zext i32 %w to i64
  %1 = load i64, ptr @data, align 8
  %2 = add i64 %1, %0
  %3 = icmp ult i32 %w, 64
  br i1 %3, label %in, label %done
in:
  %4 = add i64 %2, 4
  %5 = load i64, ptr @end, align 8
  %6 = icmp ugt i64 %4, %5
  br i1 %6, label %done, label %read
read:
  %7 = inttoptr i64 %2 to ptr
  %8 = load i32, ptr %7, align 1
  br label %done
done:
  ret i32 0`,
		},
	}, computeAfterChecks)
}
